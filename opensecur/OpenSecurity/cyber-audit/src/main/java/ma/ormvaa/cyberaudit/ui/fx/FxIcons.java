package ma.ormvaa.cyberaudit.ui.fx;

import javafx.scene.Group;
import javafx.scene.Node;
import javafx.scene.layout.StackPane;
import javafx.scene.shape.SVGPath;
import javafx.scene.shape.StrokeLineCap;
import javafx.scene.shape.StrokeLineJoin;

import java.util.Map;

/**
 * Lucide-style 24x24 stroke icons as JavaFX shapes. Stroke colour comes from CSS
 * (class "nav-icon" inside .nav-btn, "graphic-stroke" elsewhere, defaulting to -text2).
 */
public final class FxIcons {

    private static final Map<String, String> PATHS = Map.ofEntries(
            Map.entry("shield", "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4"),
            Map.entry("terminal", "M4 17l6-6-6-6 M12 19h8"),
            Map.entry("history", "M12 2a10 10 0 1 0 .001 0z M12 6v6l4 2"),
            Map.entry("network", "M4 2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2z "
                    + "M4 14h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2z M6 6h.01 M6 18h.01"),
            Map.entry("play", "M5 3l14 9-14 9z"),
            Map.entry("search", "M11 3a8 8 0 1 0 .001 0z M21 21l-4.35-4.35"),
            Map.entry("globe", "M12 2a10 10 0 1 0 .001 0z M2 12h20 M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"),
            Map.entry("sun", "M12 8a4 4 0 1 0 .001 0z M12 2v2 M12 20v2 M4.93 4.93l1.41 1.41 M17.66 17.66l1.41 1.41 M2 12h2 M20 12h2 M6.34 17.66l-1.41 1.41 M19.07 4.93l-1.41 1.41"),
            Map.entry("moon", "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"),
            Map.entry("export", "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3"),
            Map.entry("sparkles", "M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z M19 16l.7 1.8 1.8.7-1.8.7L19 21l-.7-1.8-1.8-.7 1.8-.7z"),
            Map.entry("copy", "M9 9h11v11H9z M5 15H4V4h11v1"),
            Map.entry("check", "M20 6L9 17l-5-5"),
            Map.entry("eye_shield", "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M12 9a3 3 0 1 0 .001 0z"),
            Map.entry("link", "M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71 M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"),
            Map.entry("key", "M7.5 11a4.5 4.5 0 1 0 .001 0z M11.5 13.5L21 4 M17 8l3 3 M14.5 10.5l2.5 2.5"));

    private FxIcons() {
    }

    /** @param name icon key; @param size pixel size; @param styleClass CSS class applied to the stroke path. */
    public static Node icon(String name, double size, String styleClass) {
        SVGPath path = new SVGPath();
        path.setContent(PATHS.getOrDefault(name, PATHS.get("shield")));
        path.setFill(null);
        path.setStrokeWidth(2);
        path.setStrokeLineCap(StrokeLineCap.ROUND);
        path.setStrokeLineJoin(StrokeLineJoin.ROUND);
        path.getStyleClass().add(styleClass);
        path.setMouseTransparent(true);
        Group inner = new Group(path);
        double scale = size / 24.0;
        inner.setScaleX(scale);
        inner.setScaleY(scale);
        StackPane box = new StackPane(inner);
        box.setMinSize(size, size);
        box.setPrefSize(size, size);
        box.setMaxSize(size, size);
        box.setMouseTransparent(true);
        return box;
    }

    public static Node icon(String name, double size) {
        return icon(name, size, "graphic-stroke");
    }
}
