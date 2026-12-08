/**
 * Overview timing. The first live tick waits `firstTickMs` after the page mounts: the server's
 * per-IP request budget (burst 100, 50/s) is shared by every asset and API call, so a visitor who
 * clicks straight through `/` does not spend it on data they never see. Tests set it to 0.
 */
export const overviewTiming = { firstTickMs: 1000 };
