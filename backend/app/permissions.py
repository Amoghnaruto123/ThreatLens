ROLE_DESCRIPTIONS = {
    "administrator": "Full control: users, roles, feeds, all data and settings.",
    "security_engineer": "Configures feeds and integrations, monitors platform health.",
    "incident_responder": "Manages incidents, timelines and alerts.",
    "threat_hunter": "Full read and search across intelligence; saved hunts and exports.",
    "soc_analyst": "Triages alerts, enriches and tags indicators, escalates to incidents.",
    "executive": "Read-only executive dashboards and reports.",
}

ALL_PERMISSIONS = {
    "dashboards.view",
    "intel.search",
    "indicators.enrich",
    "alerts.manage",
    "incidents.manage",
    "hunts.export",
    "reports.generate",
    "feeds.configure",
    "users.manage",
    "audit.view",
}

# Limited-access cells in the PRD matrix are granted here and refined in later phases.
ROLE_PERMISSIONS = {
    "administrator": set(ALL_PERMISSIONS),
    "security_engineer": {
        "dashboards.view", "intel.search", "indicators.enrich", "alerts.manage",
        "hunts.export", "reports.generate", "feeds.configure", "audit.view",
    },
    "incident_responder": {
        "dashboards.view", "intel.search", "indicators.enrich", "alerts.manage",
        "incidents.manage", "hunts.export", "reports.generate", "audit.view",
    },
    "threat_hunter": {
        "dashboards.view", "intel.search", "indicators.enrich", "alerts.manage",
        "incidents.manage", "hunts.export", "reports.generate",
    },
    "soc_analyst": {
        "dashboards.view", "intel.search", "indicators.enrich", "alerts.manage",
        "incidents.manage", "hunts.export", "reports.generate",
    },
    "executive": {"dashboards.view", "reports.generate"},
}


def has_permission(role_name: str, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role_name, set())
