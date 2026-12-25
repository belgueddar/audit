package ma.ormvaa.cyberaudit.ui.fx;

import com.fasterxml.jackson.databind.JsonNode;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.service.DecisionAiService;
import ma.ormvaa.cyberaudit.service.ManualOverridePolicy;

/**
 * JavaFX Inspector pane for a selected audit rule: status pill, dark evidence terminal,
 * remediation command hint with copy-to-clipboard, and collapsible auditor manual override drawer.
 */
public final class RuleDetailPaneFx extends VBox {

    @FunctionalInterface
    public interface OverrideCallback {
        void onOverride(RuleId ruleId, CheckResult newResult, String reason);
    }

    private final AppState state;
    private final OverrideCallback overrideCallback;

    private AuditRuleEvaluation currentEvaluation;
    private boolean hostElevated;
    private boolean overrideExpanded = false;

    private final Label titleLabel = FxKit.wrapped("", "h2");
    private final HBox statusHolder = new HBox();
    private final Label standardsLabel = FxKit.label("", "mono", "text-accent");
    private final Label descriptionLabel = FxKit.wrapped("", "muted");
    private final Label privWarningLabel = FxKit.wrapped("", "privilege-badge");

    private final Label evidenceHeader = FxKit.label("", "h2");
    private final Button copyEvidenceBtn = new Button();
    private final TextArea evidenceArea = FxKit.terminal(8);

    private final Label remediationHeader = FxKit.label("", "h2");
    private final Button explainAiBtn = new Button();
    private final Button openCmdHubBtn = new Button();
    private final Button copyCmdBtn = new Button();
    private final Label remediationLabel = FxKit.wrapped("", "muted");
    private final TextField commandHintField = new TextField();

    private final DecisionAiService aiService = new DecisionAiService();
    private final ProgressBar aiBusyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
    private final VBox aiExplainBox = new VBox(6);
    private boolean aiBusy = false;

    private final VBox overrideSection = new VBox(8);
    private final Button overrideToggleBtn = new Button();
    private final VBox overrideBody = new VBox(8);
    private final Button[] presetChipBtns = {new Button(), new Button(), new Button()};
    private final ComboBox<String> overrideStatusCombo = new ComboBox<>();
    private final TextField overrideReasonField = new TextField();
    private final Button applyOverrideBtn = new Button();

    public RuleDetailPaneFx(AppState state, OverrideCallback overrideCallback) {
        super(10);
        this.state = state;
        this.overrideCallback = overrideCallback;
        getStyleClass().add("card");
        setMinWidth(320);

        initUi();
        refreshI18n();
        showEvaluation(null, false);
    }

    private void initUi() {
        HBox titleRow = new HBox(8, titleLabel, FxKit.spacer(), statusHolder);
        titleRow.setAlignment(Pos.TOP_LEFT);
        HBox.setHgrow(titleLabel, Priority.ALWAYS);
        statusHolder.setAlignment(Pos.TOP_RIGHT);

        privWarningLabel.setMaxWidth(Double.MAX_VALUE);
        privWarningLabel.setManaged(false);
        privWarningLabel.setVisible(false);

        copyEvidenceBtn.getStyleClass().add("btn-ghost");
        copyEvidenceBtn.setOnAction(_ -> copyWithToast(evidenceArea.getText()));
        HBox evHeaderRow = new HBox(6, evidenceHeader, FxKit.spacer(), copyEvidenceBtn);
        evHeaderRow.setAlignment(Pos.CENTER_LEFT);

        VBox.setVgrow(evidenceArea, Priority.ALWAYS);
        evidenceArea.setMinHeight(120);

        copyCmdBtn.getStyleClass().add("btn-ghost");
        copyCmdBtn.setOnAction(_ -> copyWithToast(commandHintField.getText()));
        openCmdHubBtn.getStyleClass().add("btn-ghost");
        openCmdHubBtn.setOnAction(_ -> jumpToCommandHub());
        explainAiBtn.getStyleClass().add("btn-primary");
        explainAiBtn.setStyle("-fx-padding: 4 10; -fx-font-size: 11.5px;");
        explainAiBtn.setOnAction(_ -> runAiExplain());

        HBox remHeaderRow = new HBox(6, remediationHeader, FxKit.spacer(), copyCmdBtn);
        remHeaderRow.setAlignment(Pos.CENTER_LEFT);

        HBox remActionsRow = new HBox(8, explainAiBtn, openCmdHubBtn);
        remActionsRow.setAlignment(Pos.CENTER_LEFT);

        aiBusyBar.setMaxWidth(Double.MAX_VALUE);
        aiBusyBar.setVisible(false);
        aiBusyBar.setManaged(false);

        aiExplainBox.getStyleClass().addAll("well", "stripe-accent");
        aiExplainBox.setVisible(false);
        aiExplainBox.setManaged(false);

        commandHintField.setEditable(false);
        commandHintField.getStyleClass().add("mono");

        // Collapsible manual override drawer
        overrideToggleBtn.getStyleClass().add("btn-ghost");
        overrideToggleBtn.setMaxWidth(Double.MAX_VALUE);
        overrideToggleBtn.setAlignment(Pos.CENTER_LEFT);
        overrideToggleBtn.setOnAction(_ -> {
            overrideExpanded = !overrideExpanded;
            overrideBody.setVisible(overrideExpanded);
            overrideBody.setManaged(overrideExpanded);
            updateOverrideToggleLabel();
        });

        FlowPane chipsFlow = new FlowPane(6, 6);
        for (Button chip : presetChipBtns) {
            chip.setStyle("-fx-background-radius: 999; -fx-border-radius: 999; -fx-padding: 3 10; -fx-font-size: 11px;");
            chip.setOnAction(_ -> overrideReasonField.setText(chip.getText()));
            chipsFlow.getChildren().add(chip);
        }

        overrideStatusCombo.getItems().setAll("PASS", "WARN", "FAIL");
        overrideStatusCombo.getSelectionModel().selectFirst();
        HBox.setHgrow(overrideReasonField, Priority.ALWAYS);
        applyOverrideBtn.getStyleClass().add("btn-primary");
        applyOverrideBtn.setOnAction(_ -> applyOverride());

        HBox inputRow = new HBox(6, overrideStatusCombo, overrideReasonField, applyOverrideBtn);
        inputRow.setAlignment(Pos.CENTER_LEFT);

        overrideBody.getChildren().addAll(chipsFlow, inputRow);
        overrideBody.setVisible(false);
        overrideBody.setManaged(false);

        overrideSection.getChildren().addAll(new Separator(), overrideToggleBtn, overrideBody);

        VBox content = new VBox(8,
                titleRow,
                standardsLabel,
                descriptionLabel,
                privWarningLabel,
                evHeaderRow,
                evidenceArea,
                remHeaderRow,
                remediationLabel,
                commandHintField,
                remActionsRow,
                aiBusyBar,
                aiExplainBox,
                overrideSection);
        VBox.setVgrow(evidenceArea, Priority.ALWAYS);
        VBox.setVgrow(content, Priority.ALWAYS);

        ScrollPane scroll = new ScrollPane(content);
        scroll.setFitToWidth(true);
        scroll.setFitToHeight(true);
        scroll.setPadding(Insets.EMPTY);
        VBox.setVgrow(scroll, Priority.ALWAYS);

        getChildren().add(scroll);
    }

    private void copyWithToast(String text) {
        if (text == null || text.isBlank()) {
            return;
        }
        FxKit.copyToClipboard(text);
        state.toast(I18n.get("toast.copied"));
    }

    public void showEvaluation(AuditRuleEvaluation eval, boolean elevated) {
        this.currentEvaluation = eval;
        this.hostElevated = elevated;
        statusHolder.getChildren().clear();
        aiExplainBox.getChildren().clear();
        aiExplainBox.setVisible(false);
        aiExplainBox.setManaged(false);

        if (eval == null) {
            titleLabel.setText(I18n.get("detail.empty"));
            standardsLabel.setText("");
            descriptionLabel.setText("");
            evidenceArea.setText("");
            remediationLabel.setText("");
            commandHintField.setText("");
            privWarningLabel.setVisible(false);
            privWarningLabel.setManaged(false);
            explainAiBtn.setVisible(false);
            explainAiBtn.setManaged(false);
            openCmdHubBtn.setVisible(false);
            openCmdHubBtn.setManaged(false);
            overrideSection.setVisible(false);
            overrideSection.setManaged(false);
            return;
        }

        explainAiBtn.setVisible(true);
        explainAiBtn.setManaged(true);
        openCmdHubBtn.setVisible(true);
        openCmdHubBtn.setManaged(true);

        AuditRuleDefinition def = eval.definition();
        CheckResult res = eval.result();

        titleLabel.setText(def.id().getCode() + " — " + I18n.get(def.titleKey()));
        Node pill = FxKit.statusChip(res);
        statusHolder.getChildren().add(pill);

        standardsLabel.setText(I18n.get("detail.standards", def.cisControlRef(), def.dgssiRef(), def.weight())
                + "  ·  " + eval.durationMs() + " ms");
        descriptionLabel.setText(I18n.get(def.descriptionKey()));

        boolean showPrivWarn = (!elevated && def.requiresElevation())
                || (res instanceof CheckResult.ExecutionError err && "INSUFFICIENT_PRIVILEGES".equals(err.errorCode()));
        privWarningLabel.setVisible(showPrivWarn);
        privWarningLabel.setManaged(showPrivWarn);

        evidenceArea.setText(res.message() + "\n\n" + res.technicalEvidence());
        evidenceArea.positionCaret(0);

        String rem = res.remediationText().isBlank() ? I18n.get(def.remediationKey()) : res.remediationText();
        remediationLabel.setText(rem);

        commandHintField.setText(OsPlatform.current() == OsPlatform.WINDOWS
                ? def.windowsCommandHint() : def.linuxCommandHint());

        overrideSection.setVisible(true);
        overrideSection.setManaged(true);
        overrideReasonField.setPromptText(I18n.get("detail.override_reason_prompt"));
    }

    public void refreshI18n() {
        evidenceHeader.setText(I18n.get("detail.evidence"));
        remediationHeader.setText(I18n.get("detail.remediation"));
        copyEvidenceBtn.setText(I18n.get("btn.copy"));
        copyCmdBtn.setText(I18n.get("btn.copy_command"));
        explainAiBtn.setText(aiBusy ? I18n.get("ai.explaining") : I18n.get("ai.explain_btn"));
        openCmdHubBtn.setText(I18n.get("ai.open_cmdhub"));
        privWarningLabel.setText(I18n.get("detail.priv_warning"));
        applyOverrideBtn.setText(I18n.get("btn.apply_override"));
        presetChipBtns[0].setText(I18n.get("override.preset.1"));
        presetChipBtns[1].setText(I18n.get("override.preset.2"));
        presetChipBtns[2].setText(I18n.get("override.preset.3"));
        updateOverrideToggleLabel();
        showEvaluation(currentEvaluation, hostElevated);
    }

    private void updateOverrideToggleLabel() {
        overrideToggleBtn.setText((overrideExpanded ? "▾  " : "▸  ") + I18n.get("detail.override_box"));
    }

    private void applyOverride() {
        if (currentEvaluation == null || overrideCallback == null) {
            return;
        }
        String selected = overrideStatusCombo.getSelectionModel().getSelectedItem();
        if (selected == null) {
            selected = "PASS";
        }
        String reason = overrideReasonField.getText() == null ? "" : overrideReasonField.getText().trim();
        if (!ManualOverridePolicy.isAcceptableReason(reason)) {
            state.toast(I18n.get("toast.override_reason_required"));
            return;
        }
        if (!state.confirm(I18n.get("dialog.override.title"),
                I18n.get("dialog.override.confirm", currentEvaluation.definition().id().getCode(), selected))) {
            return;
        }
        String evidence = "Manual override applied by auditor. Reason: " + reason
                + "\nPrevious probe status: " + currentEvaluation.probeStatus();
        CheckResult newResult = switch (selected) {
            case "PASS" -> new CheckResult.Success("[MANUAL OVERRIDE] " + reason, evidence);
            case "WARN" -> new CheckResult.Warning("[MANUAL OVERRIDE] " + reason, evidence,
                    I18n.get(currentEvaluation.definition().remediationKey()));
            default     -> new CheckResult.Failure("[MANUAL OVERRIDE] " + reason, evidence,
                    I18n.get(currentEvaluation.definition().remediationKey()));
        };
        overrideCallback.onOverride(currentEvaluation.definition().id(), newResult, reason);
    }

    private void jumpToCommandHub() {
        if (currentEvaluation == null) {
            return;
        }
        String cmdId = DecisionAiService.commandHubIdForRule(currentEvaluation.definition().id());
        state.navigate(AuditApp.VIEW_COMMANDS);
        state.selectCommand.accept(cmdId);
    }

    private void runAiExplain() {
        if (aiBusy || currentEvaluation == null) {
            return;
        }
        AuditRuleEvaluation targetEval = currentEvaluation;
        boolean elevated = hostElevated;
        OsPlatform platform = state.endpoint.get() != null
                ? state.endpoint.get().platform() : OsPlatform.current();

        aiBusy = true;
        explainAiBtn.setDisable(true);
        explainAiBtn.setText(I18n.get("ai.explaining"));
        aiBusyBar.setVisible(true);
        aiBusyBar.setManaged(true);

        Thread.ofVirtual().name("ai-explain-" + targetEval.definition().id().getCode()).start(() -> {
            DecisionAiService.Outcome out = aiService.explainRule(targetEval, platform, elevated);
            Platform.runLater(() -> {
                aiBusy = false;
                explainAiBtn.setDisable(false);
                explainAiBtn.setText(I18n.get("ai.explain_btn"));
                aiBusyBar.setVisible(false);
                aiBusyBar.setManaged(false);
                if (currentEvaluation != targetEval) {
                    return;
                }
                aiExplainBox.getChildren().clear();
                if (out.ok()) {
                    renderAiExplanation(out.payload());
                } else {
                    aiExplainBox.getChildren().add(FxKit.wrapped(out.error(), "text-fail"));
                }
                aiExplainBox.setVisible(true);
                aiExplainBox.setManaged(true);
            });
        });
    }

    private void renderAiExplanation(JsonNode p) {
        aiExplainBox.getChildren().add(FxKit.label(I18n.get("ai.explain.risk"), "h2", "text-accent"));
        aiExplainBox.getChildren().add(FxKit.wrapped(p.path("riskExplanation").asText()));

        aiExplainBox.getChildren().add(FxKit.label(I18n.get("ai.explain.steps"), "h2", "text-accent"));
        int stepNum = 1;
        for (JsonNode step : p.path("fixSteps")) {
            String text = step.asText();
            Label stepLbl = FxKit.wrapped((stepNum++) + ". " + text, "mono");
            HBox.setHgrow(stepLbl, Priority.ALWAYS);
            Button cp = new Button(I18n.get("btn.copy"));
            cp.getStyleClass().add("btn-ghost");
            cp.setOnAction(_ -> copyWithToast(text));
            HBox row = new HBox(6, stepLbl, cp);
            row.setAlignment(Pos.TOP_LEFT);
            aiExplainBox.getChildren().add(row);
        }

        String verify = p.path("verifyCommand").asText("");
        if (!verify.isBlank()) {
            aiExplainBox.getChildren().add(FxKit.label(I18n.get("ai.explain.verify") + ": " + verify, "mono", "muted"));
        }
        String rollback = p.path("rollbackCommand").asText("");
        if (!rollback.isBlank()) {
            aiExplainBox.getChildren().add(FxKit.label(I18n.get("ai.explain.rollback") + ": " + rollback, "mono", "muted"));
        }
    }

    public Region asRegion() {
        return this;
    }
}
