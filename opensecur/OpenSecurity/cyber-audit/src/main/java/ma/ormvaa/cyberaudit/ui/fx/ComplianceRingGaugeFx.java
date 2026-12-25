package ma.ormvaa.cyberaudit.ui.fx;

import javafx.animation.KeyFrame;
import javafx.animation.KeyValue;
import javafx.animation.Timeline;
import javafx.beans.property.DoubleProperty;
import javafx.beans.property.SimpleDoubleProperty;
import javafx.geometry.Pos;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.ArcType;
import javafx.scene.shape.StrokeLineCap;
import javafx.util.Duration;
import ma.ormvaa.cyberaudit.model.RiskLevel;

/**
 * Antialiased circular compliance ring gauge in JavaFX with smooth animated sweep
 * and live dark/light theme adaptation.
 */
public final class ComplianceRingGaugeFx extends StackPane {

    private final Canvas canvas = new Canvas(140, 140);
    private final Label scoreLabel = new Label("—");
    private final Label subLabel = new Label("READY");
    private final DoubleProperty displayScore = new SimpleDoubleProperty(0.0);

    private int targetScore = -1;
    private RiskLevel riskLevel = RiskLevel.MODERATE;
    private String readyText = "READY";
    private String riskText = "—";
    private Timeline timeline;

    public ComplianceRingGaugeFx() {
        setMinSize(140, 140);
        setPrefSize(140, 140);
        setMaxSize(140, 140);

        scoreLabel.getStyleClass().add("score-big");
        subLabel.getStyleClass().add("gauge-sub");

        VBox center = new VBox(0, scoreLabel, subLabel);
        center.setAlignment(Pos.CENTER);
        center.setMouseTransparent(true);

        getChildren().addAll(canvas, center);

        displayScore.addListener((_, _, _) -> redraw());
        FxTheme.darkProperty().addListener((_, _, _) -> redraw());
        redraw();
    }

    public void setReadyLabel(String localizedReadyLabel) {
        if (localizedReadyLabel != null && !localizedReadyLabel.isBlank()) {
            this.readyText = localizedReadyLabel;
            if (targetScore < 0) {
                subLabel.setText(readyText);
            }
            redraw();
        }
    }

    public void setScore(int score, RiskLevel risk, String localizedRiskLabel) {
        int clamped = Math.max(0, Math.min(100, score));
        this.targetScore = clamped;
        this.riskLevel = risk;
        this.riskText = localizedRiskLabel;

        if (timeline != null) {
            timeline.stop();
        }
        timeline = new Timeline(new KeyFrame(
                Duration.millis(420),
                new KeyValue(displayScore, clamped, javafx.animation.Interpolator.EASE_OUT)));
        timeline.play();
        redraw();
    }

    public void reset() {
        if (timeline != null) {
            timeline.stop();
        }
        targetScore = -1;
        displayScore.set(0.0);
        riskText = "—";
        redraw();
    }

    private Color riskColor() {
        boolean dark = FxTheme.isDark();
        return switch (riskLevel) {
            case EXCELLENT -> dark ? Color.web("#10B981") : Color.web("#059669");
            case MODERATE  -> dark ? Color.web("#F59E0B") : Color.web("#D97706");
            case HIGH_RISK -> dark ? Color.web("#F97316") : Color.web("#EA580C");
            case CRITICAL  -> dark ? Color.web("#EF4444") : Color.web("#DC2626");
        };
    }

    private void redraw() {
        GraphicsContext gc = canvas.getGraphicsContext2D();
        double w = canvas.getWidth();
        double h = canvas.getHeight();
        gc.clearRect(0, 0, w, h);

        double inset = 9.0;
        double size = Math.min(w, h) - inset * 2;
        double x = (w - size) / 2.0;
        double y = (h - size) / 2.0;

        gc.setLineWidth(8.0);
        gc.setLineCap(StrokeLineCap.ROUND);
        gc.setStroke(FxTheme.isDark() ? Color.web("#222C3D") : Color.web("#E3E8EF"));
        gc.strokeArc(x, y, size, size, 90, -360, ArcType.OPEN);

        if (targetScore >= 0) {
            Color accent = riskColor();
            double sweep = -(displayScore.get() / 100.0) * 360.0;
            gc.setStroke(accent);
            gc.strokeArc(x, y, size, size, 90, sweep, ArcType.OPEN);
            scoreLabel.setText(String.valueOf((int) Math.round(displayScore.get())));
            subLabel.setText(riskText);
            subLabel.setTextFill(accent);
        } else {
            scoreLabel.setText("—");
            subLabel.setText(readyText);
            subLabel.setTextFill(FxTheme.isDark() ? Color.web("#93A0B5") : Color.web("#5B677A"));
        }
    }
}
