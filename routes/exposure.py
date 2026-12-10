"""Monitoring -> Exposure: which domains a known, exploited flaw can reach.

Read from the newest stored scan of each domain; nothing is sent to any host
(exposure.py says why a live test is out of the question).
"""

from __future__ import annotations

from flask import jsonify, render_template, request

import db
import exposure


def _overview():
    profile_id = request.args.get("profile") or "nemesiis"
    if profile_id not in exposure.PROFILES:
        return None
    return exposure.evaluate(profile_id, db.newest_scan_per_domain())


def register(app, *, subnav):
    @app.route("/monitoring/exposure")
    def monitoring_exposure_view():
        overview = _overview()
        if overview is None:
            return "Unknown profile", 404
        return render_template("monitoring_exposure.html", section="monitoring",
                               subnav=subnav(), overview=overview,
                               profiles=list(exposure.PROFILES.values()))

    @app.route("/api/exposure")
    def api_exposure():
        overview = _overview()
        if overview is None:
            return jsonify({"error": "Unknown profile",
                            "profiles": sorted(exposure.PROFILES)}), 404
        return jsonify(overview)
