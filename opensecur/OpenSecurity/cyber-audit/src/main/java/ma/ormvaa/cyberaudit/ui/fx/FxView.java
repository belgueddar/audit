package ma.ormvaa.cyberaudit.ui.fx;

import javafx.scene.Parent;

/** A workspace page hosted by {@link AuditApp}. */
public interface FxView {

    /** The page's root node (created once; must be cheap to re-show). */
    Parent root();

    /** Called on the FX thread after construction and whenever the UI language changes. */
    default void refreshI18n() {
    }
}
