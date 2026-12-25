package ma.ormvaa.cyberaudit.ui.fx;

import javafx.beans.property.BooleanProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.scene.Parent;
import javafx.scene.Scene;

import java.util.Objects;

/** Light / dark theme switch driven by the "dark" style class on the scene root plus one shared stylesheet. */
public final class FxTheme {

    private static final String STYLESHEET =
            Objects.requireNonNull(FxTheme.class.getResource("/fx/auditcraft.css")).toExternalForm();
    private static final BooleanProperty DARK = new SimpleBooleanProperty(false);

    private FxTheme() {
    }

    public static BooleanProperty darkProperty() {
        return DARK;
    }

    public static boolean isDark() {
        return DARK.get();
    }

    public static void toggle() {
        DARK.set(!DARK.get());
    }

    public static void install(Scene scene) {
        scene.getStylesheets().add(STYLESHEET);
        Parent root = scene.getRoot();
        apply(root);
        DARK.addListener((_, _, _) -> apply(scene.getRoot()));
    }

    private static void apply(Parent root) {
        root.getStyleClass().remove("dark");
        if (DARK.get()) {
            root.getStyleClass().add("dark");
        }
    }
}
