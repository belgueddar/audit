package ma.ormvaa.cyberaudit.ui.fx;

import javafx.animation.FadeTransition;
import javafx.animation.PauseTransition;
import javafx.animation.SequentialTransition;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.util.Duration;
import ma.ormvaa.cyberaudit.model.CheckResult;

/** Small factory helpers so every view builds identical cards, chips and labels. */
public final class FxKit {

    private FxKit() {
    }

    public static VBox card(Node... children) {
        VBox box = new VBox(8, children);
        box.getStyleClass().add("card");
        return box;
    }

    public static Label label(String text, String... styleClasses) {
        Label l = new Label(text);
        l.getStyleClass().addAll(styleClasses);
        return l;
    }

    /** Pill label. variant: pass|warn|fail|error|high|neutral|accent. */
    public static Label chip(String text, String variant) {
        Label l = new Label(text);
        l.getStyleClass().addAll("chip", "chip-" + variant);
        return l;
    }

    /** Status pill for a rule result (PASS / WARN / FAIL / ERROR). */
    public static Label statusChip(CheckResult result) {
        String variant = switch (result) {
            case CheckResult.Success _ -> "pass";
            case CheckResult.Warning _ -> "warn";
            case CheckResult.Failure _ -> "fail";
            case CheckResult.ExecutionError _ -> "error";
        };
        String prefix = switch (result) {
            case CheckResult.Success _ -> "\u25CF ";
            case CheckResult.Warning _ -> "\u25B2 ";
            case CheckResult.Failure _ -> "\u2715 ";
            case CheckResult.ExecutionError _ -> "! ";
        };
        return chip(prefix + result.statusCode(), variant);
    }

    public static Region spacer() {
        Region r = new Region();
        HBox.setHgrow(r, Priority.ALWAYS);
        return r;
    }

    public static Button primaryButton(String text, Node graphic) {
        Button b = new Button(text, graphic);
        b.getStyleClass().add("btn-primary");
        return b;
    }

    /** Read-only wrapped text that sizes itself to its content (for use inside VBox cards). */
    public static Label wrapped(String text, String... styleClasses) {
        Label l = new Label(text);
        l.setWrapText(true);
        l.setMinHeight(Region.USE_PREF_SIZE);
        l.getStyleClass().addAll(styleClasses);
        return l;
    }

    public static TextArea terminal(int rows) {
        TextArea t = new TextArea();
        t.setEditable(false);
        t.setWrapText(true);
        t.setPrefRowCount(rows);
        t.getStyleClass().addAll("terminal", "mono");
        return t;
    }

    public static void copyToClipboard(String text) {
        ClipboardContent cc = new ClipboardContent();
        cc.putString(text == null ? "" : text);
        Clipboard.getSystemClipboard().setContent(cc);
    }

    /** Transient bottom-centre toast shown over the app's overlay layer. */
    public static void toast(StackPane overlay, String message) {
        Runnable show = () -> {
            Label l = new Label(message);
            HBox box = new HBox(l);
            box.getStyleClass().add("toast");
            box.setAlignment(Pos.CENTER);
            box.setMaxSize(Region.USE_PREF_SIZE, Region.USE_PREF_SIZE);
            box.setMouseTransparent(true);
            StackPane.setAlignment(box, Pos.BOTTOM_CENTER);
            StackPane.setMargin(box, new Insets(0, 0, 28, 0));
            box.setOpacity(0);
            overlay.getChildren().add(box);
            FadeTransition in = new FadeTransition(Duration.millis(160), box);
            in.setToValue(1);
            PauseTransition hold = new PauseTransition(Duration.millis(2200));
            FadeTransition out = new FadeTransition(Duration.millis(300), box);
            out.setToValue(0);
            SequentialTransition seq = new SequentialTransition(in, hold, out);
            seq.setOnFinished(_ -> overlay.getChildren().remove(box));
            seq.play();
        };
        if (Platform.isFxApplicationThread()) {
            show.run();
        } else {
            Platform.runLater(show);
        }
    }
}
