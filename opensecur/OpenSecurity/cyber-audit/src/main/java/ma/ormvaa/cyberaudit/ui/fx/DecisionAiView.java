package ma.ormvaa.cyberaudit.ui.fx;

import com.fasterxml.jackson.databind.JsonNode;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.service.DecisionAiService;
import ma.ormvaa.cyberaudit.service.ScoreSimulator;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * JavaFX AI Decision Advisor workspace: connects to the Python 3 decision host (Gemini),
 * supports Executive / Technical / Compliance modes & 4 fix strategies, renders card-based
 * remediation priorities with clickable rule jumps, and displays a deterministic score simulator bar.
 */
public final class DecisionAiView implements FxView {

    private static final String[] MODES = {"EXECUTIVE", "TECHNICAL", "COMPLIANCE"};
    private static final String[] STRATEGIES = {"RISK", "FASTEST", "LEAST_DISRUPTIVE", "COMPLIANCE"};

    private final AppState state;
    private final DecisionAiService service = new DecisionAiService();
    private final VBox root = new VBox(12);

    private final Label title = FxKit.label("", "title");
    private final Label subtitle = FxKit.label("", "subtitle");
    private final Label modeLbl = FxKit.label("", "subtitle");
    private final Label strategyLbl = FxKit.label("", "subtitle");
    private final ComboBox<String> modeCombo = new ComboBox<>();
    private final ComboBox<String> strategyCombo = new ComboBox<>();
    private final Button apiKeyBtn = new Button("", FxIcons.icon("key", 13));
    private final Button copyBtn = new Button("", FxIcons.icon("copy", 13));
    private final Button analyzeBtn = FxKit.primaryButton("", FxIcons.icon("sparkles", 14));
    private final ProgressBar busyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
    private final VBox resultsList = new VBox(12);
    private final ScrollPane scroll = new ScrollPane(resultsList);
    private final Label askHeaderLbl = FxKit.label("", "h2");
    private final TextField askField = new TextField();
    private final Button askBtn = FxKit.primaryButton("", FxIcons.icon("sparkles", 13));
    private final VBox chatHistoryBox = new VBox(8);
    private final Label status = FxKit.label("", "muted");

    private JsonNode lastPayload;
    private AuditReport lastReport;
    private String lastPlainText = "";
    private boolean busy = false;
    private boolean askBusy = false;

    public DecisionAiView(AppState state) {
        this.state = state;
        buildUi();
        FxTheme.darkProperty().addListener((_, _, _) -> rebuildResults());
        refreshI18n();
    }

    private void buildUi() {
        VBox titleBox = new VBox(2, title, subtitle);

        apiKeyBtn.setOnAction(_ -> GeminiApiKeyDialog.show(state, service, () -> status.setText(I18n.get("ai.key.saved"))));
        copyBtn.setOnAction(_ -> {
            if (!lastPlainText.isBlank()) {
                FxKit.copyToClipboard(lastPlainText);
                state.toast(I18n.get("toast.copied"));
            }
        });
        analyzeBtn.setOnAction(_ -> runAnalysis());

        HBox controls = new HBox(8, modeLbl, modeCombo, strategyLbl, strategyCombo, apiKeyBtn, copyBtn, analyzeBtn);
        controls.setAlignment(Pos.CENTER_RIGHT);

        HBox header = new HBox(12, titleBox, FxKit.spacer(), controls);
        header.setAlignment(Pos.CENTER_LEFT);

        busyBar.setMaxWidth(Double.MAX_VALUE);
        busyBar.setVisible(false);
        busyBar.setManaged(false);

        resultsList.setPadding(new Insets(2, 6, 12, 2));
        scroll.setFitToWidth(true);
        VBox.setVgrow(scroll, Priority.ALWAYS);

        // Interactive "Ask the Auditor" Q&A card
        HBox.setHgrow(askField, Priority.ALWAYS);
        askField.setOnAction(_ -> runAskAuditor());
        askBtn.setOnAction(_ -> runAskAuditor());
        HBox askInputRow = new HBox(8, askField, askBtn);
        askInputRow.setAlignment(Pos.CENTER_LEFT);
        VBox askCard = FxKit.card(askHeaderLbl, chatHistoryBox, askInputRow);

        root.getChildren().addAll(header, busyBar, scroll, askCard, status);
    }

    private void fillCombos() {
        int m = Math.max(0, modeCombo.getSelectionModel().getSelectedIndex());
        int st = Math.max(0, strategyCombo.getSelectionModel().getSelectedIndex());
        modeCombo.getItems().clear();
        for (String k : MODES) {
            modeCombo.getItems().add(I18n.get("ai.mode." + k));
        }
        strategyCombo.getItems().clear();
        for (String k : STRATEGIES) {
            strategyCombo.getItems().add(I18n.get("ai.strategy." + k));
        }
        modeCombo.getSelectionModel().select(Math.min(m, modeCombo.getItems().size() - 1));
        strategyCombo.getSelectionModel().select(Math.min(st, strategyCombo.getItems().size() - 1));
    }

    private void runAnalysis() {
        if (busy) {
            return;
        }
        AuditReport report = state.currentReport.get();
        if (report == null) {
            status.setText(I18n.get("ai.error.no_scan"));
            state.toast(I18n.get("ai.error.no_scan"));
            return;
        }
        String mode = MODES[Math.max(0, modeCombo.getSelectionModel().getSelectedIndex())];
        String strategy = STRATEGIES[Math.max(0, strategyCombo.getSelectionModel().getSelectedIndex())];
        busy = true;
        analyzeBtn.setDisable(true);
        analyzeBtn.setText(I18n.get("ai.analyzing"));
        busyBar.setVisible(true);
        busyBar.setManaged(true);
        status.setText(I18n.get("ai.status.sending"));

        Thread.ofVirtual().name("ai-decision-runner").start(() -> {
            DecisionAiService.Outcome outcome = service.analyze(report, mode, strategy);
            Platform.runLater(() -> {
                busy = false;
                busyBar.setVisible(false);
                busyBar.setManaged(false);
                analyzeBtn.setDisable(false);
                analyzeBtn.setText(I18n.get("ai.analyze"));
                if (outcome.ok()) {
                    lastPayload = outcome.payload();
                    lastReport = report;
                    lastPlainText = renderPlainText(lastPayload, report);
                    rebuildResults();
                    scroll.setVvalue(0);
                    status.setText(outcome.cached() ? I18n.get("ai.status.cached") : I18n.get("ai.status.done"));
                } else {
                    status.setText(I18n.get("ai.status.failed") + " " + outcome.error());
                }
            });
        });
    }

    private void rebuildResults() {
        resultsList.getChildren().clear();
        if (lastPayload == null || lastReport == null) {
            resultsList.getChildren().add(buildPlaceholderCard());
        } else {
            buildResultCards(lastPayload, lastReport);
        }
    }

    private VBox buildPlaceholderCard() {
        VBox card = FxKit.card();
        card.setAlignment(Pos.CENTER);
        card.setPadding(new Insets(48, 28, 48, 28));
        Label text = FxKit.wrapped(I18n.get("ai.placeholder"), "muted");
        text.setMaxWidth(480);
        text.setAlignment(Pos.CENTER);
        card.getChildren().addAll(FxIcons.icon("sparkles", 42), text);
        return card;
    }

    private void buildResultCards(JsonNode p, AuditReport report) {
        List<String> order = new ArrayList<>();
        for (JsonNode e : p.path("priorities")) {
            order.add(e.path("ruleId").asText());
        }
        List<ScoreSimulator.Step> steps = ScoreSimulator.cumulative(report, order);
        int current = report.globalScore();
        int projected = steps.isEmpty() ? current : steps.getLast().scoreAfter();

        String overallRisk = p.path("overallRisk").asText("MEDIUM");

        // 1. Hero executive card + score simulator bar
        VBox hero = FxKit.card();
        hero.getStyleClass().add(stripeForSeverity(overallRisk));

        HBox heroTop = new HBox(8,
                FxKit.label(I18n.get("ai.overall_risk"), "h2"),
                FxKit.chip(overallRisk, chipVariantForSeverity(overallRisk)));
        heroTop.setAlignment(Pos.CENTER_LEFT);

        Label summary = FxKit.wrapped(p.path("executiveSummary").asText(), "");
        ScoreSimulationBar simBar = new ScoreSimulationBar(
                current, projected, I18n.get("ai.score_now"), I18n.get("ai.score_after"));

        hero.getChildren().addAll(heroTop, summary, simBar);
        resultsList.getChildren().add(hero);

        // 2. Remediation priority cards
        resultsList.getChildren().add(FxKit.label(I18n.get("ai.priorities"), "section-label"));
        int idx = 1;
        for (JsonNode e : p.path("priorities")) {
            String ruleCode = e.path("ruleId").asText();
            String prio = e.path("priority").asText("MEDIUM");
            String effort = e.path("effort").asText("MEDIUM");

            VBox card = FxKit.card();
            card.getStyleClass().add(stripeForSeverity(prio));

            Button ruleLink = new Button("#" + (idx++) + "  " + ruleCode + " — " + ruleTitle(report, ruleCode));
            ruleLink.getStyleClass().addAll("btn-ghost", "h2");
            ruleLink.setPadding(new Insets(2, 6, 2, 0));
            RuleId matchedRule = findRuleId(ruleCode);
            if (matchedRule != null) {
                ruleLink.setOnAction(_ -> state.jumpToRule.accept(matchedRule));
            }

            HBox chips = new HBox(6);
            chips.setAlignment(Pos.CENTER_RIGHT);
            chips.getChildren().add(FxKit.chip(prio, chipVariantForSeverity(prio)));
            chips.getChildren().add(FxKit.chip(I18n.get("ai.effort") + ": " + effort, "neutral"));
            for (ScoreSimulator.Step st : steps) {
                if (st.ruleId().equals(ruleCode)) {
                    chips.getChildren().add(FxKit.chip("+" + st.gain() + " pts → " + st.scoreAfter(), "pass"));
                }
            }

            HBox cardHeader = new HBox(8, ruleLink, FxKit.spacer(), chips);
            cardHeader.setAlignment(Pos.CENTER_LEFT);

            Label rationale = FxKit.wrapped(e.path("rationale").asText(), "muted");

            String actionText = e.path("action").asText();
            Label arrow = FxKit.label("→", "h2", "text-accent");
            Label actionLbl = FxKit.wrapped(actionText);
            HBox.setHgrow(actionLbl, Priority.ALWAYS);
            Button copyAction = new Button(I18n.get("btn.copy"));
            copyAction.getStyleClass().add("btn-ghost");
            copyAction.setOnAction(_ -> {
                FxKit.copyToClipboard(actionText);
                state.toast(I18n.get("toast.copied"));
            });
            HBox actionButtons = new HBox(4);
            actionButtons.setAlignment(Pos.TOP_RIGHT);
            if (matchedRule != null) {
                Button openHub = new Button(I18n.get("ai.open_cmdhub"));
                openHub.getStyleClass().add("btn-ghost");
                openHub.setOnAction(_ -> {
                    state.navigate(AuditApp.VIEW_COMMANDS);
                    state.selectCommand.accept(DecisionAiService.commandHubIdForRule(matchedRule));
                });
                actionButtons.getChildren().add(openHub);
            }
            actionButtons.getChildren().add(copyAction);
            HBox well = new HBox(8, arrow, actionLbl, actionButtons);
            well.setAlignment(Pos.TOP_LEFT);
            well.getStyleClass().add("well");

            card.getChildren().addAll(cardHeader, rationale, well);
            resultsList.getChildren().add(card);
        }

        // 3. Quick wins card
        JsonNode wins = p.path("quickWins");
        if (wins.isArray() && !wins.isEmpty()) {
            resultsList.getChildren().add(FxKit.label(I18n.get("ai.quick_wins"), "section-label"));
            VBox qw = FxKit.card();
            qw.getStyleClass().add("stripe-pass");
            for (JsonNode w : wins) {
                qw.getChildren().add(FxKit.wrapped("✓  " + w.asText()));
            }
            resultsList.getChildren().add(qw);
        }

        Label disc = FxKit.wrapped(I18n.get("ai.disclaimer"), "subtitle");
        disc.setStyle("-fx-font-style: italic;");
        resultsList.getChildren().add(disc);
    }

    private static RuleId findRuleId(String code) {
        for (RuleId r : RuleId.values()) {
            if (r.getCode().equalsIgnoreCase(code)) {
                return r;
            }
        }
        return null;
    }

    private static String ruleTitle(AuditReport report, String id) {
        for (AuditRuleEvaluation ev : report.evaluations()) {
            if (ev.definition().id().getCode().equals(id)) {
                return I18n.get(ev.definition().titleKey());
            }
        }
        return "";
    }

    private static String chipVariantForSeverity(String sev) {
        return switch (sev.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "fail";
            case "HIGH" -> "high";
            case "MEDIUM" -> "warn";
            case "LOW" -> "accent";
            default -> "pass";
        };
    }

    private static String stripeForSeverity(String sev) {
        return switch (sev.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "stripe-fail";
            case "HIGH" -> "stripe-high";
            case "MEDIUM" -> "stripe-warn";
            case "LOW" -> "stripe-accent";
            default -> "stripe-pass";
        };
    }

    static String renderPlainText(JsonNode p, AuditReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append(I18n.get("ai.overall_risk")).append(": ").append(p.path("overallRisk").asText()).append("\n\n");
        sb.append(p.path("executiveSummary").asText()).append("\n\n");
        sb.append(I18n.get("ai.priorities")).append("\n");
        List<String> order = new ArrayList<>();
        for (JsonNode e : p.path("priorities")) {
            order.add(e.path("ruleId").asText());
        }
        List<ScoreSimulator.Step> steps = ScoreSimulator.cumulative(report, order);
        int i = 1;
        for (JsonNode e : p.path("priorities")) {
            sb.append("\n").append(i++).append(". [").append(e.path("priority").asText()).append("] ")
                    .append(e.path("ruleId").asText())
                    .append("  (").append(I18n.get("ai.effort")).append(": ").append(e.path("effort").asText()).append(")")
                    .append("\n   ").append(e.path("rationale").asText())
                    .append("\n   → ").append(e.path("action").asText()).append("\n");
        }
        if (!steps.isEmpty()) {
            sb.append("\n").append(I18n.get("ai.simulation")).append(" (").append(report.globalScore())
                    .append(" → ").append(steps.getLast().scoreAfter()).append(")\n");
            for (ScoreSimulator.Step st : steps) {
                sb.append("  ").append(I18n.get("ai.sim.fix")).append(" ").append(st.ruleId()).append(" → ")
                        .append(st.scoreAfter()).append("/100  (+").append(st.gain()).append(")\n");
            }
        }
        JsonNode wins = p.path("quickWins");
        if (wins.isArray() && !wins.isEmpty()) {
            sb.append("\n").append(I18n.get("ai.quick_wins")).append("\n");
            for (JsonNode w : wins) {
                sb.append("  • ").append(w.asText()).append("\n");
            }
        }
        sb.append("\n").append(I18n.get("ai.disclaimer"));
        return sb.toString();
    }

    @Override
    public Parent root() {
        return root;
    }

    @Override
    public void refreshI18n() {
        fillCombos();
        title.setText(I18n.get("ai.title"));
        subtitle.setText(I18n.get("ai.subtitle"));
        modeLbl.setText(I18n.get("ai.mode_label"));
        strategyLbl.setText(I18n.get("ai.strategy_label"));
        apiKeyBtn.setText(I18n.get("ai.key.btn"));
        copyBtn.setText(I18n.get("btn.copy"));
        analyzeBtn.setText(busy ? I18n.get("ai.analyzing") : I18n.get("ai.analyze"));
        askHeaderLbl.setText(I18n.get("ai.ask.header"));
        askField.setPromptText(I18n.get("ai.ask.prompt"));
        askBtn.setText(askBusy ? I18n.get("ai.ask.asking") : I18n.get("ai.ask.send"));
        if (lastPayload != null && lastReport != null) {
            lastPlainText = renderPlainText(lastPayload, lastReport);
        }
        rebuildResults();
    }

    private void runAskAuditor() {
        if (askBusy) {
            return;
        }
        AuditReport report = state.currentReport.get();
        if (report == null) {
            status.setText(I18n.get("ai.error.no_scan"));
            state.toast(I18n.get("ai.error.no_scan"));
            return;
        }
        String question = askField.getText() == null ? "" : askField.getText().trim();
        if (question.isEmpty()) {
            status.setText(I18n.get("ai.ask.empty"));
            return;
        }
        askBusy = true;
        askBtn.setDisable(true);
        askBtn.setText(I18n.get("ai.ask.asking"));
        busyBar.setVisible(true);
        busyBar.setManaged(true);

        Thread.ofVirtual().name("ai-ask-auditor").start(() -> {
            DecisionAiService.Outcome out = service.askAuditor(report, question);
            Platform.runLater(() -> {
                askBusy = false;
                askBtn.setDisable(false);
                askBtn.setText(I18n.get("ai.ask.send"));
                busyBar.setVisible(false);
                busyBar.setManaged(false);
                if (out.ok()) {
                    askField.clear();
                    appendChatTurn(question, out.payload());
                    status.setText(I18n.get("ai.status.done"));
                } else {
                    status.setText(I18n.get("ai.status.failed") + " " + out.error());
                }
            });
        });
    }

    private void appendChatTurn(String question, JsonNode payload) {
        if (chatHistoryBox.getChildren().size() >= 6) {
            chatHistoryBox.getChildren().removeFirst();
        }
        VBox turn = new VBox(6);
        turn.getStyleClass().addAll("well", "stripe-accent");

        Label qLbl = FxKit.wrapped("Q: " + question, "h2");
        Label aLbl = FxKit.wrapped(payload.path("answer").asText());
        turn.getChildren().addAll(qLbl, aLbl);

        String next = payload.path("suggestedNextStep").asText("");
        if (!next.isBlank()) {
            turn.getChildren().add(FxKit.wrapped(I18n.get("ai.ask.next_step") + " " + next, "text-accent"));
        }

        JsonNode cited = payload.path("citedRules");
        if (cited.isArray() && !cited.isEmpty()) {
            FlowPane chips = new FlowPane(6, 4);
            chips.getChildren().add(FxKit.label(I18n.get("ai.ask.cited"), "subtitle"));
            for (JsonNode r : cited) {
                String code = r.asText();
                RuleId rid = findRuleId(code);
                Button b = new Button(code);
                b.getStyleClass().addAll("chip", "chip-accent");
                if (rid != null) {
                    b.setOnAction(_ -> state.jumpToRule.accept(rid));
                }
                chips.getChildren().add(b);
            }
            turn.getChildren().add(chips);
        }
        chatHistoryBox.getChildren().add(turn);
    }

    /** Custom canvas bar contrasting current posture score vs deterministic projected score. */
    private static final class ScoreSimulationBar extends VBox {
        private final Canvas canvas = new Canvas(400, 14);
        private final int current;
        private final int projected;

        ScoreSimulationBar(int current, int projected, String nowLabel, String afterLabel) {
            super(4);
            this.current = current;
            this.projected = projected;

            Label left = FxKit.label(nowLabel + ": " + current + "/100", "mono", "text-fail");
            left.setStyle("-fx-font-weight: bold;");
            Label right = FxKit.label(afterLabel + ": " + projected + "/100", "mono", "text-pass");
            right.setStyle("-fx-font-weight: bold;");
            HBox labels = new HBox(left, FxKit.spacer(), right);

            StackPane barWrap = new StackPane(canvas);
            barWrap.setMinHeight(14);
            barWrap.setPrefHeight(14);
            barWrap.setMaxWidth(Double.MAX_VALUE);
            canvas.widthProperty().bind(barWrap.widthProperty());
            canvas.widthProperty().addListener((_, _, _) -> draw());

            getChildren().addAll(labels, barWrap);
            setMinHeight(Region.USE_PREF_SIZE);
            draw();
        }

        private void draw() {
            double w = Math.max(10, canvas.getWidth());
            double h = canvas.getHeight();
            GraphicsContext gc = canvas.getGraphicsContext2D();
            gc.clearRect(0, 0, w, h);

            boolean dark = FxTheme.isDark();
            gc.setFill(dark ? Color.web("#1E293B") : Color.web("#E2E8F0"));
            gc.fillRoundRect(0, 0, w, h, h, h);

            double pw = Math.max(0, Math.min(w, w * projected / 100.0));
            double cw = Math.max(0, Math.min(w, w * current / 100.0));

            gc.setFill(dark ? Color.web("#34D399", 0.55) : Color.web("#15803D", 0.45));
            gc.fillRoundRect(0, 0, pw, h, h, h);

            gc.setFill(dark ? Color.web("#F87171") : Color.web("#B91C1C"));
            gc.fillRoundRect(0, 0, cw, h, h, h);
        }
    }
}
