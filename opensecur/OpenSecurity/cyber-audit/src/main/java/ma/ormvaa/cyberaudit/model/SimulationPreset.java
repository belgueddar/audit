package ma.ormvaa.cyberaudit.model;

/**
 * Simulation presets for training/tabletop exercises (always flagged isSimulated=true).
 */
public enum SimulationPreset {
    ZERO_TRUST_HARDENED("preset.hardened"),
    PARTIAL_WORKSTATION("preset.partial"),
    COMPROMISED_ENDPOINT("preset.compromised");

    private final String i18nKey;

    SimulationPreset(String i18nKey) {
        this.i18nKey = i18nKey;
    }

    public String getI18nKey() {
        return i18nKey;
    }
}

