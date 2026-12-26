"""Six ways past the sign-in, found by reading it as an attacker would.

Each let somebody in, or let another site act for somebody, while the
settings said it could not happen.
"""

import base64
from unittest import mock

from enterprise_harness import EnterpriseAppTestCase

_PASSWORD = "Str0ng-Local-Pass!"


class _Answer:
    ok = True

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data

    def raise_for_status(self):
        return None


class FederatedAddressTests(EnterpriseAppTestCase):
    """The address decides which account somebody gets, so it must be proven."""

    def _sign_in(self, provider, *answers, **cfg):
        config = {**self.auth.oauth_config(), "provider": provider, "token_url": "https://idp.example/t",
                  "userinfo_url": "https://idp.example/u", **cfg}
        with mock.patch.object(self.auth, "oauth_config", return_value=config), \
                mock.patch.object(self.auth.requests, "post", return_value=_Answer({"access_token": "x"})), \
                mock.patch.object(self.auth.requests, "get", side_effect=[_Answer(a) for a in answers]):
            return self.auth.exchange_code("code", "https://domainlens.example/auth/callback")

    def test_an_unverified_github_address_is_not_used(self):
        # Adding admin@example.com to a new GitHub account, without ever
        # confirming it, gave the administrator's account.
        profile = self._sign_in("github", {"id": 5, "login": "someone"},
                                [{"email": "admin@example.com", "primary": True, "verified": False}])
        self.assertIsNone(profile.get("email"))

    def test_a_verified_github_address_signs_in(self):
        # GitHub's id is a number; reading it as text ended every GitHub
        # sign-in in an error page.
        profile = self._sign_in("github", {"id": 5, "login": "someone"},
                                [{"email": "admin@example.com", "primary": True, "verified": True}])
        self.assertEqual("admin", self.auth.resolve_federated_user(profile)["role"])

    def test_an_address_the_provider_calls_unverified_is_not_used(self):
        for value in (False, "false"):
            profile = self._sign_in("oidc", {"sub": "1", "email": "admin@example.com", "email_verified": value})
            self.assertIsNone(profile["email"])
        # Many providers leave the claim out; that says nothing either way.
        self.assertEqual("admin@example.com",
                         self._sign_in("oidc", {"sub": "1", "email": "admin@example.com"})["email"])

    def test_mail_from_any_entra_tenant_is_not_trusted(self):
        # In a tenant of their own an attacker types any address as `mail`.
        graph = {"id": "oid", "mail": "admin@example.com",
                 "userPrincipalName": "eve@attacker.onmicrosoft.example"}
        for tenant in (None, "organizations", "common"):
            profile = self._sign_in("azure", graph, tenant_id=tenant)
            self.assertEqual("eve@attacker.onmicrosoft.example", profile["email"])
        # With one tenant, its administrator is yours.
        self.assertEqual("admin@example.com",
                         self._sign_in("azure", graph, tenant_id="1111-2222")["email"])


class RequiredMfaTests(EnterpriseAppTestCase):
    def setUp(self):
        super().setUp()
        settings = self.app_module._settings_store
        self.addCleanup(mock.patch.stopall)
        original = self.auth._settings_section
        mock.patch.object(self.auth, "_settings_section", lambda name: (
            {**original(name), "mfa_required": True} if name == "auth_local" else original(name))).start()
        self.assertIsNotNone(settings)

    def _password_only(self):
        return self.client.post("/auth/local/login",
                                data={"email": "admin@example.com", "password": _PASSWORD})

    def test_a_password_alone_opens_nothing_but_the_setup(self):
        # It only redirected after signing in: any other address skipped it.
        self.assertIn("/account/security", self._password_only().location)
        self.assertEqual(200, self.client.get("/account/security").status_code)
        for page in ("/", "/admin/settings", "/reports"):
            answer = self.client.get(page)
            self.assertEqual((302, True), (answer.status_code, "/account/security" in answer.location), page)
        self.assertEqual(403, self.client.get("/api/history").status_code)

    def test_setting_it_up_opens_the_rest(self):
        self._password_only()
        self.client.post("/account/mfa/start", data={"password": _PASSWORD})
        with self.client.session_transaction() as sess:
            secret = sess[self.auth.SESSION_MFA_SETUP_SECRET]
        self.client.post("/account/mfa/confirm", data={"code": self.auth.totp_at(secret)})
        self.assertEqual(200, self.client.get("/api/history").status_code)


class OneTimeCodeTests(EnterpriseAppTestCase):
    def test_a_code_works_once(self):
        secret = self.auth.generate_totp_secret()
        self.db.update_user(self.users["admin"], mfa_enabled=True, mfa_secret=secret)
        code = self.auth.totp_at(secret)

        def sign_in():
            client = self.app_module.app.test_client()
            client.post("/auth/local/login", data={"email": "admin@example.com", "password": _PASSWORD})
            client.post("/auth/mfa", data={"code": code})
            return client.get("/api/history").status_code

        self.assertEqual(200, sign_in())
        self.assertEqual(401, sign_in(), "a code that was used signed in a second time")

    def test_a_saml_assertion_works_once(self):
        import saml_sp
        saml_sp._used_assertions.clear()
        xml = ('<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">'
               '<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="_once"><Subject>'
               '<NameID>admin@example.com</NameID></Subject></Assertion></Response>')
        body = base64.b64encode(xml.encode()).decode()
        self.assertEqual("admin@example.com", saml_sp.parse_saml_response(body, {"allow_unsigned": True})["email"])
        with self.assertRaises(saml_sp.SamlValidationError):
            saml_sp.parse_saml_response(body, {"allow_unsigned": True})


class CrossSiteTests(EnterpriseAppTestCase):
    def test_a_password_the_browser_remembers_is_no_proof(self):
        # Behind a proxy that asks for a password, the browser adds
        # Authorization: Basic to every request, also one another site makes.
        answer = self.client.post("/logout-not-a-page", headers={
            "Authorization": "Basic eDp5", "Sec-Fetch-Site": "cross-site"})
        self.login_as("admin")
        refused = self.client.post("/api/preferences/theme", json={"theme": "dark"}, headers={
            "Authorization": "Basic eDp5", "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(403, refused.status_code)
        self.assertIn("did not come from", refused.get_json()["error"])
        self.assertNotEqual(200, answer.status_code)


class EmbeddedAddressTests(EnterpriseAppTestCase):
    def test_an_internal_address_inside_an_ipv6_one_is_internal(self):
        import net_guard
        for address in ("64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "::7f00:1", "::1", "::"):
            self.assertFalse(net_guard.is_public(address), address)
        self.assertTrue(net_guard.is_public("64:ff9b::808:808"))
        self.assertTrue(net_guard.is_public("2606:4700::1111"))
