package ma.ormvaa.cyberaudit.i18n;

import java.text.MessageFormat;
import java.util.List;
import java.util.Locale;
import java.util.MissingResourceException;
import java.util.ResourceBundle;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;

/**
 * Thread-safe bilingual (FR / EN) ResourceBundle manager supporting live runtime locale switching
 * and per-thread locale pinning so concurrent Virtual-Thread scans never produce mixed-locale reports.
 */
public final class I18n {

    private static final String BUNDLE_BASE = "i18n.messages";
    private static final ResourceBundle EN_BUNDLE = loadBundle(Locale.ENGLISH);
    private static final ResourceBundle FR_BUNDLE = loadBundle(Locale.FRENCH);
    private static volatile Locale currentLocale = Locale.ENGLISH;
    private static volatile ResourceBundle currentBundle = EN_BUNDLE;
    private static final ThreadLocal<Locale> PINNED_LOCALE = new ThreadLocal<>();
    private static final List<Runnable> LISTENERS = new CopyOnWriteArrayList<>();

    private I18n() {
    }

    public static Locale getLocale() {
        Locale pinned = PINNED_LOCALE.get();
        return pinned != null ? pinned : currentLocale;
    }

    private static Locale normalizeSupportedLocale(Locale locale) {
        return (locale != null && "fr".equalsIgnoreCase(locale.getLanguage()))
                ? Locale.FRENCH
                : Locale.ENGLISH;
    }

    private static ResourceBundle bundleForSupportedLocale(Locale normalized) {
        return Locale.FRENCH.equals(normalized) ? FR_BUNDLE : EN_BUNDLE;
    }

    /**
     * Executes {@code action} with the calling thread pinned to {@code locale}, isolating background
     * Virtual-Thread scans and report generation from concurrent UI locale toggles.
     */
    public static <T> T withLocale(Locale locale, Supplier<T> action) {
        Locale prev = PINNED_LOCALE.get();
        PINNED_LOCALE.set(normalizeSupportedLocale(locale));
        try {
            return action.get();
        } finally {
            if (prev == null) {
                PINNED_LOCALE.remove();
            } else {
                PINNED_LOCALE.set(prev);
            }
        }
    }

    public static synchronized void setLocale(Locale locale) {
        Locale target = normalizeSupportedLocale(locale);
        currentLocale = target;
        currentBundle = bundleForSupportedLocale(target);
        for (Runnable listener : LISTENERS) {
            try {
                listener.run();
            } catch (Exception ignored) {
            }
        }
    }

    public static void toggleLanguage() {
        if ("fr".equalsIgnoreCase(currentLocale.getLanguage())) {
            setLocale(Locale.ENGLISH);
        } else {
            setLocale(Locale.FRENCH);
        }
    }

    public static void addLocaleChangeListener(Runnable listener) {
        if (listener != null) {
            LISTENERS.add(listener);
        }
    }

    public static void removeLocaleChangeListener(Runnable listener) {
        LISTENERS.remove(listener);
    }

    public static String get(String key, Object... args) {
        Locale activeLocale = getLocale();
        ResourceBundle activeBundle = (PINNED_LOCALE.get() != null)
                ? bundleForSupportedLocale(activeLocale)
                : currentBundle;
        String pattern;
        try {
            pattern = activeBundle.getString(key);
        } catch (MissingResourceException e) {
            return "!" + key + "!";
        }
        if (args == null || args.length == 0) {
            return pattern;
        }
        return new MessageFormat(pattern, activeLocale).format(args);
    }

    public static ResourceBundle getBundle(Locale locale) {
        return loadBundle(locale);
    }

    private static ResourceBundle loadBundle(Locale locale) {
        return ResourceBundle.getBundle(BUNDLE_BASE, locale, ResourceBundle.Control.getNoFallbackControl(ResourceBundle.Control.FORMAT_PROPERTIES));
    }
}

