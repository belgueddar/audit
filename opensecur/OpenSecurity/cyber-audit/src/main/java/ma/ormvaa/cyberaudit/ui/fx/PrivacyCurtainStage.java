package ma.ormvaa.cyberaudit.ui.fx;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.Rectangle2D;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.input.Clipboard;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import ma.ormvaa.cyberaudit.i18n.I18n;

/**
 * Full-screen always-on-top defensive JavaFX Privacy Curtain overlay triggered when Screen Guard
 * detects a high-confidence (>= 90%) credential, payment-card, or PII exposure.
 * Never displays raw secret text—only the sanitized signal name and probability.
 */
public final class PrivacyCurtainStage {

    private Stage stage;
    private final Label titleLbl = new Label();
    private final Label subLbl = new Label();
    private final Label detailLbl = new Label();
    private final Button wipeDismissBtn = new Button();
    private final Button dismissBtn = new Button();

    public void engage(String topSignal, String category, double probability) {
        ensureCreated();
        Rectangle2D bounds = Screen.getPrimary().getBounds();
        stage.setX(bounds.getMinX());
        stage.setY(bounds.getMinY());
        stage.setWidth(bounds.getWidth());
        stage.setHeight(bounds.getHeight());

        titleLbl.setText("🛡  " + I18n.get("guard.curtain.title"));
        subLbl.setText(I18n.get("guard.curtain.sub"));
        int pct = (int) Math.round(probability * 100.0);
        detailLbl.setText("Signal: " + topSignal + "   ·   Category: " + category + "   ·   Confidence: " + pct + "%");
        wipeDismissBtn.setText(I18n.get("guard.curtain.wipe_dismiss"));
        dismissBtn.setText(I18n.get("guard.curtain.dismiss"));

        if (!stage.isShowing()) {
            stage.show();
        }
        stage.toFront();
    }

    public void dismiss() {
        if (stage != null && stage.isShowing()) {
            stage.hide();
        }
    }

    private void ensureCreated() {
        if (stage != null) {
            return;
        }
        stage = new Stage(StageStyle.UNDECORATED);
        stage.setAlwaysOnTop(true);
        stage.setOpacity(0.96);

        titleLbl.setStyle("-fx-text-fill: #F87171; -fx-font-size: 24px; -fx-font-weight: bold;");
        subLbl.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 15px;");
        subLbl.setWrapText(true);
        detailLbl.setStyle("-fx-text-fill: #FBBF24; -fx-font-family: monospace; -fx-font-size: 14px; -fx-font-weight: bold;");

        wipeDismissBtn.setStyle("-fx-background-color: #DC2626; -fx-text-fill: white; -fx-font-weight: bold; "
                + "-fx-background-radius: 10; -fx-padding: 10 20; -fx-cursor: hand; -fx-font-size: 14px;");
        wipeDismissBtn.setOnAction(_ -> {
            Clipboard.getSystemClipboard().clear();
            dismiss();
        });

        dismissBtn.setStyle("-fx-background-color: #1E293B; -fx-text-fill: #F8FAFC; -fx-border-color: #475569; "
                + "-fx-border-radius: 10; -fx-background-radius: 10; -fx-padding: 10 20; -fx-cursor: hand; -fx-font-size: 14px;");
        dismissBtn.setOnAction(_ -> dismiss());

        HBox actions = new HBox(14, wipeDismissBtn, dismissBtn);
        actions.setAlignment(Pos.CENTER);

        VBox card = new VBox(16, titleLbl, subLbl, detailLbl, actions);
        card.setAlignment(Pos.CENTER);
        card.setMaxWidth(760);
        card.setPadding(new Insets(36, 44, 36, 44));
        card.setStyle("-fx-background-color: #111827; -fx-border-color: #EF4444; -fx-border-width: 2; "
                + "-fx-background-radius: 18; -fx-border-radius: 18;");

        StackPane backdrop = new StackPane(card);
        backdrop.setStyle("-fx-background-color: #050811;");

        Scene scene = new Scene(backdrop, 900, 600);
        scene.setOnKeyPressed(e -> {
            if (e.getCode() == KeyCode.ESCAPE) {
                dismiss();
                e.consume();
            }
        });
        stage.setScene(scene);
    }
}
