"""Offline scan adapter; frozen fixture has no package applicability records."""
def scan(sbom,snapshot):
    return {"matches":[],"status":"NO_MATCHING_FIXTURE_RECORDS","limitations":["Exact ecosystem/version-range matching is not implemented."]}
