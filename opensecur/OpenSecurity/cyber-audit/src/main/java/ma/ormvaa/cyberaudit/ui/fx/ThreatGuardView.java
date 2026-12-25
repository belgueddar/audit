package ma.ormvaa.cyberaudit.ui.fx;

import com.fasterxml.jackson.databind.JsonNode;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.input.Clipboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import javafx.util.Duration;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.service.AuditReportGeneratorService;
import ma.ormvaa.cyberaudit.service.DecisionAiService;
import ma.ormvaa.cyberaudit.service.JsonSupport;
import ma.ormvaa.cyberaudit.service.LinkSecurityService;
import ma.ormvaa.cyberaudit.service.ThreatHeuristicsService;

import java.awt.Toolkit;
import java.io.File;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Threat &amp; Link Guard workspace combining:
 * <ol>
 *   <li><b>Non-Clickable Short-Link Unfurler &amp; SOC Defanger</b> (SSRF-protected hop chain, homograph checks,
 *       tracker stripper, clipboard link/secret watcher, and {@code gemini-decision-2} phishing scoring).</li>
 *   <li><b>Screen Guard Live</b> ({@code gemini-decision-2} {@code noul}/{@code choice}/{@code score} probability bars,
 *       Policy Packs, 64-bit {@code dHash} frame diffing, System 1 -&gt; System 2 escalation, active Privacy Curtain,
 *       screen-share auto-arm, password-vault pause, and metadata-only SIEM incident log).</li>
 *   <li><b>Multimodal &amp; File Spoof Scanner</b> (magic-byte vs extension mismatch + double-extension check +
 *       {@code gemini-decision-2} PDF fraud/quishing and audio Vishing inspection).</li>
 * </ol>
 */
public final class ThreatGuardView implements FxView {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    public record IncidentRecord(
            Instant timestamp,
            String source,
            String category,
            String topSignal,
            double maxProbability,
            double severityScore,
            String actionTaken) {
    }

    private final AppState state;
    private final LinkSecurityService linkService = new LinkSecurityService(true);
    private final DecisionAiService aiService = new DecisionAiService();
    private final PrivacyCurtainStage curtainStage = new PrivacyCurtainStage();

    private final VBox root = new VBox(12);
    private final Label titleLbl = FxKit.label("", "title");
    private final Label subtitleLbl = FxKit.label("", "subtitle");
    private final Button apiKeyBtn = new Button("", FxIcons.icon("key", 13));

    // Segmented sub-tabs
    private final ToggleButton tabLinksBtn = new ToggleButton();
    private final ToggleButton tabScreenBtn = new ToggleButton();
    private final ToggleButton tabFilesBtn = new ToggleButton();
    private final StackPane subViewsStack = new StackPane();

    // ==================== SUB-TAB 1: LINK UNFURLER & DEFANGER ====================
    private final VBox linksPane = new VBox(12);
    private final TextField urlInputField = new TextField();
    private final Button pasteClipBtn = new Button();
    private final Button unfurlBtn = FxKit.primaryButton("", FxIcons.icon("link", 13));
    private final CheckBox linkAiCheck = new CheckBox();
    private final CheckBox clipGuardCheck = new CheckBox();
    private final Button cleanClipBtn = new Button();
    private final Button wipeClipBtn = new Button();
    private final Label clipStatusLbl = FxKit.label("", "subtitle");
    private final Label nonClickableBanner = FxKit.wrapped("", "sim-banner");
    private final ProgressBar linkBusyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
    private final VBox linkResultsBox = new VBox(10);
    private boolean linkBusy = false;
    private String lastClipboardSnapshot = "";
    private Timeline clipboardTimeline;

    // ==================== SUB-TAB 2: SCREEN GUARD LIVE ====================
    private final VBox screenPane = new VBox(12);
    private final Button scanOnceBtn = new Button();
    private final ToggleButton liveGuardBtn = new ToggleButton();
    private final Button testCurtainBtn = new Button();
    private final Button screenWipeClipBtn = new Button();
    private final CheckBox packDevCheck = new CheckBox();
    private final CheckBox packPrivCheck = new CheckBox();
    private final CheckBox packPhishCheck = new CheckBox();
    private final CheckBox packEntCheck = new CheckBox();
    private final CheckBox optDiffCheck = new CheckBox();
    private final CheckBox optSys2Check = new CheckBox();
    private final CheckBox optAutoShareCheck = new CheckBox();
    private final CheckBox optVaultPauseCheck = new CheckBox();
    private final CheckBox optCurtainCheck = new CheckBox();
    private final ProgressBar screenBusyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
    private final Label screenTelemetryLbl = FxKit.label("", "mono", "muted");
    private final VBox screenMetersBox = new VBox(8);
    private final ObservableList<IncidentRecord> incidents = FXCollections.observableArrayList();
    private final TableView<IncidentRecord> incidentTable = new TableView<>(incidents);
    private final Button exportIncidentsBtn = new Button("", FxIcons.icon("export", 13));
    private final Button clearIncidentsBtn = new Button();

    private Timeline liveScreenTimeline;
    private Timeline autoShareTimeline;
    private boolean screenScanBusy = false;
    private Long lastFrameDHash = null;
    private int skippedFramesCount = 0;

    // ==================== SUB-TAB 3: MULTIMODAL & FILE SPOOF ====================
    private final VBox filesPane = new VBox(12);
    private final Label dropTitleLbl = FxKit.wrapped("", "h2");
    private final Button chooseFileBtn = FxKit.primaryButton("", FxIcons.icon("search", 13));
    private final ProgressBar fileBusyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
    private final VBox fileResultsBox = new VBox(10);
    private boolean fileBusy = false;

    public ThreatGuardView(AppState state) {
        this.state = state;
        buildUi();
        startPassiveMonitors();
        refreshI18n();
    }

    private void buildUi() {
        VBox hdrLeft = new VBox(2, titleLbl, subtitleLbl);

        ToggleGroup tabs = new ToggleGroup();
        tabLinksBtn.setToggleGroup(tabs);
        tabScreenBtn.setToggleGroup(tabs);
        tabFilesBtn.setToggleGroup(tabs);
        tabLinksBtn.setSelected(true);

        tabLinksBtn.setOnAction(_ -> switchSubTab(0));
        tabScreenBtn.setOnAction(_ -> switchSubTab(1));
        tabFilesBtn.setOnAction(_ -> switchSubTab(2));

        apiKeyBtn.setOnAction(_ -> GeminiApiKeyDialog.show(state, aiService, null));

        HBox segBar = new HBox(3, tabLinksBtn, tabScreenBtn, tabFilesBtn);
        segBar.getStyleClass().add("segmented");
        segBar.setAlignment(Pos.CENTER_RIGHT);

        HBox headerRight = new HBox(8, apiKeyBtn, segBar);
        headerRight.setAlignment(Pos.CENTER_RIGHT);

        HBox header = new HBox(12, hdrLeft, FxKit.spacer(), headerRight);
        header.setAlignment(Pos.CENTER_LEFT);

        buildLinksSubView();
        buildScreenGuardSubView();
        buildFilesSubView();

        subViewsStack.getChildren().addAll(linksPane, screenPane, filesPane);
        VBox.setVgrow(subViewsStack, Priority.ALWAYS);
        switchSubTab(0);

        root.getChildren().addAll(header, subViewsStack);
    }

    private void switchSubTab(int idx) {
        if (!tabLinksBtn.isSelected() && !tabScreenBtn.isSelected() && !tabFilesBtn.isSelected()) {
            (idx == 0 ? tabLinksBtn : (idx == 1 ? tabScreenBtn : tabFilesBtn)).setSelected(true);
        }
        linksPane.setVisible(idx == 0);
        linksPane.setManaged(idx == 0);
        screenPane.setVisible(idx == 1);
        screenPane.setManaged(idx == 1);
        filesPane.setVisible(idx == 2);
        filesPane.setManaged(idx == 2);
    }

    // ========================================================================
    // 1. NON-CLICKABLE SHORT-LINK UNFURLER & DEFANGER
    // ========================================================================

    private void buildLinksSubView() {
        HBox.setHgrow(urlInputField, Priority.ALWAYS);
        urlInputField.setOnAction(_ -> runLinkInspection());

        pasteClipBtn.setOnAction(_ -> {
            String clip = Clipboard.getSystemClipboard().getString();
            if (clip != null && !clip.isBlank()) {
                // Immediately display defanged form in the input box so raw links are neutralized on sight
                String candidate = LinkSecurityService.extractFirstUrl(clip).orElse(clip.trim());
                urlInputField.setText(LinkSecurityService.defangUrl(candidate));
            }
        });
        unfurlBtn.setOnAction(_ -> runLinkInspection());
        linkAiCheck.setSelected(true);

        HBox inputRow = new HBox(8, urlInputField, pasteClipBtn, unfurlBtn, linkAiCheck);
        inputRow.setAlignment(Pos.CENTER_LEFT);

        cleanClipBtn.getStyleClass().add("btn-ghost");
        cleanClipBtn.setOnAction(_ -> defangAndCleanClipboard());
        wipeClipBtn.getStyleClass().add("btn-danger");
        wipeClipBtn.setOnAction(_ -> {
            Clipboard.getSystemClipboard().clear();
            lastClipboardSnapshot = "";
            state.toast("✓ Clipboard wiped");
        });

        HBox clipRow = new HBox(10, clipGuardCheck, clipStatusLbl, FxKit.spacer(), cleanClipBtn, wipeClipBtn);
        clipRow.setAlignment(Pos.CENTER_LEFT);

        VBox controlsCard = FxKit.card(inputRow, clipRow);

        nonClickableBanner.setMaxWidth(Double.MAX_VALUE);

        linkBusyBar.setMaxWidth(Double.MAX_VALUE);
        linkBusyBar.setVisible(false);
        linkBusyBar.setManaged(false);

        ScrollPane scroll = new ScrollPane(linkResultsBox);
        scroll.setFitToWidth(true);
        VBox.setVgrow(scroll, Priority.ALWAYS);

        linksPane.getChildren().addAll(controlsCard, nonClickableBanner, linkBusyBar, scroll);
    }

    private void defangAndCleanClipboard() {
        String clip = Clipboard.getSystemClipboard().getString();
        if (clip == null || clip.isBlank()) {
            return;
        }
        LinkSecurityService.UnfurlResult res = linkService.inspectAndUnfurl(
                LinkSecurityService.extractFirstUrl(clip).orElse(clip), false);
        if (!res.defangedCleanFinal().isBlank()) {
            FxKit.copyToClipboard(res.defangedCleanFinal());
            lastClipboardSnapshot = res.defangedCleanFinal();
            state.toast(I18n.get("toast.copied") + " (" + res.defangedCleanFinal() + ")");
        }
    }

    private void runLinkInspection() {
        if (linkBusy) {
            return;
        }
        String raw = urlInputField.getText() == null ? "" : urlInputField.getText().trim();
        if (raw.isEmpty()) {
            return;
        }
        // Replace input text immediately with defanged text so even the input box stays defanged
        urlInputField.setText(LinkSecurityService.defangUrl(raw));
        boolean useAi = linkAiCheck.isSelected();

        linkBusy = true;
        unfurlBtn.setDisable(true);
        linkBusyBar.setVisible(true);
        linkBusyBar.setManaged(true);

        Thread.ofVirtual().name("link-unfurl-inspector").start(() -> {
            LinkSecurityService.UnfurlResult unfurled = linkService.inspectAndUnfurl(raw, true);
            DecisionAiService.Outcome aiOut = useAi ? aiService.decideLinkThreat(unfurled) : null;
            Platform.runLater(() -> {
                linkBusy = false;
                unfurlBtn.setDisable(false);
                linkBusyBar.setVisible(false);
                linkBusyBar.setManaged(false);
                renderLinkInspection(unfurled, aiOut);
            });
        });
    }

    private void renderLinkInspection(LinkSecurityService.UnfurlResult u, DecisionAiService.Outcome aiOut) {
        linkResultsBox.getChildren().clear();

        // Determine combined risk badge (strictly non-clickable!)
        String verdict = u.ssrfBlocked() ? "SSRF_BLOCKED"
                : (u.localRiskScore() >= 55 ? "HIGH_RISK" : (u.localRiskScore() >= 20 ? "SUSPICIOUS" : "LOW_LOCAL_RISK"));
        if (aiOut != null && aiOut.ok() && aiOut.payload() != null) {
            String aiVerdict = aiOut.payload().path("verdict").asText("").toUpperCase(Locale.ROOT);
            if (!aiVerdict.isBlank() && !"BENIGN".equals(aiVerdict)) {
                verdict = aiVerdict;
            } else if ("LOW_LOCAL_RISK".equals(verdict) && "BENIGN".equals(aiVerdict)) {
                verdict = "BENIGN";
            }
        }
        String chipVariant = switch (verdict) {
            case "PHISHING", "MALWARE", "SSRF_BLOCKED", "HIGH_RISK" -> "fail";
            case "SUSPICIOUS" -> "warn";
            default -> "pass";
        };

        VBox summaryCard = FxKit.card();
        summaryCard.getStyleClass().add("fail".equals(chipVariant) ? "stripe-fail"
                : ("warn".equals(chipVariant) ? "stripe-warn" : "stripe-pass"));

        HBox topRow = new HBox(8,
                FxKit.chip(verdict, chipVariant),
                FxKit.chip("Local Heuristic Risk: " + u.localRiskScore() + "/100", "neutral"),
                FxKit.chip("Hops: " + u.hops().size(), "neutral"));
        if (u.strippedTrackerCount() > 0) {
            topRow.getChildren().add(FxKit.chip("-" + u.strippedTrackerCount() + " trackers stripped", "accent"));
        }
        topRow.setAlignment(Pos.CENTER_LEFT);

        summaryCard.getChildren().addAll(
                topRow,
                buildDefangedReadOnlyRow(I18n.get("guard.link.orig"), u.defangedOriginal()),
                buildDefangedReadOnlyRow(I18n.get("guard.link.final"), u.defangedFinal()),
                buildDefangedReadOnlyRow(I18n.get("guard.link.clean"), u.defangedCleanFinal()));

        if (!u.heuristicFlags().isEmpty()) {
            FlowPane flagsFlow = new FlowPane(6, 6);
            for (String flag : u.heuristicFlags()) {
                boolean severe = flag.contains("SSRF") || flag.contains("SPOOF") || flag.contains("HOMOGRAPH")
                        || flag.contains("PAYLOAD") || flag.contains("RAW_IP");
                flagsFlow.getChildren().add(FxKit.chip(flag, severe ? "fail" : "warn"));
            }
            summaryCard.getChildren().add(flagsFlow);
        }
        if (u.errorMessage() != null && !u.errorMessage().isBlank()) {
            summaryCard.getChildren().add(FxKit.wrapped(u.errorMessage(), "muted"));
        }
        linkResultsBox.getChildren().add(summaryCard);

        // Non-clickable hop chain card
        VBox hopsCard = FxKit.card(FxKit.label(I18n.get("guard.link.hops"), "h2"));
        for (LinkSecurityService.Hop hop : u.hops()) {
            String codeTxt = hop.statusCode() > 0 ? "HTTP " + hop.statusCode() : "LOCAL";
            String variant = hop.note().startsWith("BLOCKED") ? "fail"
                    : (hop.statusCode() >= 300 && hop.statusCode() < 400 ? "warn" : "accent");
            Label urlText = FxKit.wrapped(hop.defangedUrl(), "mono");
            HBox.setHgrow(urlText, Priority.ALWAYS);
            Label noteLbl = FxKit.label(hop.note(), "subtitle");
            HBox row = new HBox(8, FxKit.chip("#" + hop.step() + " · " + codeTxt, variant), urlText, noteLbl);
            row.setAlignment(Pos.CENTER_LEFT);
            row.getStyleClass().add("well");
            hopsCard.getChildren().add(row);
        }
        linkResultsBox.getChildren().add(hopsCard);

        // Gemini Decision 2 probability meters card
        if (aiOut != null) {
            VBox aiCard = FxKit.card(FxKit.label(I18n.get("guard.link.ai_probs"), "h2"));
            if (aiOut.ok() && aiOut.payload() != null) {
                JsonNode p = aiOut.payload();
                HBox meta = new HBox(8,
                        FxKit.chip(p.path("model").asText("gemini-decision-2"), "accent"),
                        FxKit.chip("Verdict: " + p.path("verdict").asText(), chipVariant),
                        FxKit.chip(String.format(Locale.ROOT, "Severity: %.2f / 2.00", p.path("threatScore").asDouble()), "neutral"));
                aiCard.getChildren().add(meta);
                appendProbabilityBars(aiCard, p.path("probabilities"));
                appendSystem2CardIfPresent(aiCard, p.path("system2"));

                if (p.path("maxProbability").asDouble() >= 0.80) {
                    recordIncident("LINK_GUARD", p.path("verdict").asText(), "url_phishing_or_malware",
                            p.path("maxProbability").asDouble(), p.path("threatScore").asDouble(), "DEFANGED_NON_CLICKABLE");
                }
            } else {
                aiCard.getChildren().add(FxKit.wrapped(aiOut.error(), "muted"));
            }
            linkResultsBox.getChildren().add(aiCard);
        }
    }

    /** Strictly non-clickable read-only monospace field + Copy Defanged IOC button (zero Hyperlinks!). */
    private HBox buildDefangedReadOnlyRow(String label, String defangedValue) {
        Label lbl = FxKit.label(label + ":", "subtitle");
        lbl.setMinWidth(185);
        TextField tf = new TextField(defangedValue);
        tf.setEditable(false);
        tf.getStyleClass().add("mono");
        HBox.setHgrow(tf, Priority.ALWAYS);
        Button copyBtn = new Button(I18n.get("guard.link.copy_defanged"));
        copyBtn.getStyleClass().add("btn-ghost");
        copyBtn.setOnAction(_ -> {
            FxKit.copyToClipboard(defangedValue);
            lastClipboardSnapshot = defangedValue;
            state.toast(I18n.get("toast.copied"));
        });
        HBox row = new HBox(8, lbl, tf, copyBtn);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }

    // ========================================================================
    // 2. SCREEN GUARD LIVE (GEMINI DECISION 2 + PRIVACY CURTAIN)
    // ========================================================================

    private void buildScreenGuardSubView() {
        scanOnceBtn.setOnAction(_ -> triggerScreenGuardCapture(true));
        liveGuardBtn.getStyleClass().add("btn-primary");
        liveGuardBtn.setOnAction(_ -> toggleLiveScreenGuard(liveGuardBtn.isSelected()));

        testCurtainBtn.getStyleClass().add("btn-ghost");
        testCurtainBtn.setOnAction(_ -> curtainStage.engage("manual_privacy_shield_test", "credential_leak", 0.99));

        screenWipeClipBtn.getStyleClass().add("btn-danger");
        screenWipeClipBtn.setOnAction(_ -> {
            Clipboard.getSystemClipboard().clear();
            state.toast("✓ Clipboard sanitized");
        });

        HBox topActions = new HBox(8, scanOnceBtn, liveGuardBtn, testCurtainBtn, FxKit.spacer(), screenWipeClipBtn);
        topActions.setAlignment(Pos.CENTER_LEFT);

        packDevCheck.setSelected(true);
        packPrivCheck.setSelected(true);
        packPhishCheck.setSelected(true);
        packEntCheck.setSelected(false);
        FlowPane packsFlow = new FlowPane(14, 6, packDevCheck, packPrivCheck, packPhishCheck, packEntCheck);

        optDiffCheck.setSelected(true);
        optSys2Check.setSelected(true);
        optAutoShareCheck.setSelected(false);
        optVaultPauseCheck.setSelected(true);
        optCurtainCheck.setSelected(true);
        FlowPane optsFlow = new FlowPane(14, 6, optDiffCheck, optSys2Check, optAutoShareCheck, optVaultPauseCheck, optCurtainCheck);

        VBox configCard = FxKit.card(topActions, packsFlow, optsFlow, screenTelemetryLbl);

        screenBusyBar.setMaxWidth(Double.MAX_VALUE);
        screenBusyBar.setVisible(false);
        screenBusyBar.setManaged(false);

        VBox metersCard = FxKit.card(screenMetersBox);

        // Metadata-only incident log table
        TableColumn<IncidentRecord, String> cTime = new TableColumn<>("Time");
        cTime.setCellValueFactory(c -> new SimpleStringProperty(TS_FMT.format(c.getValue().timestamp())));
        cTime.setPrefWidth(150);

        TableColumn<IncidentRecord, String> cSrc = new TableColumn<>("Source");
        cSrc.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().source()));
        cSrc.setPrefWidth(110);

        TableColumn<IncidentRecord, String> cCat = new TableColumn<>("Category");
        cCat.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().category()));
        cCat.setPrefWidth(140);

        TableColumn<IncidentRecord, String> cSig = new TableColumn<>("Top Signal");
        cSig.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().topSignal()));
        cSig.setPrefWidth(165);

        TableColumn<IncidentRecord, String> cProb = new TableColumn<>("Probability");
        cProb.setCellValueFactory(c -> new SimpleStringProperty(
                String.format(Locale.ROOT, "%.1f%% (sev %.2f)", c.getValue().maxProbability() * 100.0, c.getValue().severityScore())));
        cProb.setPrefWidth(140);

        TableColumn<IncidentRecord, String> cAct = new TableColumn<>("Action");
        cAct.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().actionTaken()));
        cAct.setPrefWidth(160);

        incidentTable.getColumns().add(cTime);
        incidentTable.getColumns().add(cSrc);
        incidentTable.getColumns().add(cCat);
        incidentTable.getColumns().add(cSig);
        incidentTable.getColumns().add(cProb);
        incidentTable.getColumns().add(cAct);
        incidentTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        incidentTable.setPrefHeight(180);

        exportIncidentsBtn.setOnAction(_ -> exportIncidentsJson());
        clearIncidentsBtn.getStyleClass().add("btn-ghost");
        clearIncidentsBtn.setOnAction(_ -> incidents.clear());

        Label incLbl = FxKit.label("", "h2");
        incLbl.textProperty().bind(new SimpleStringProperty(""));
        HBox incHdr = new HBox(8, FxKit.label(I18n.get("guard.screen.incidents"), "h2"),
                FxKit.spacer(), exportIncidentsBtn, clearIncidentsBtn);
        incHdr.setAlignment(Pos.CENTER_LEFT);

        VBox incCard = FxKit.card(incHdr, incidentTable);
        VBox.setVgrow(incCard, Priority.ALWAYS);

        ScrollPane screenScroll = new ScrollPane(new VBox(10, metersCard, incCard));
        screenScroll.setFitToWidth(true);
        VBox.setVgrow(screenScroll, Priority.ALWAYS);

        screenPane.getChildren().addAll(configCard, screenBusyBar, screenScroll);
    }

    private void toggleLiveScreenGuard(boolean active) {
        if (liveScreenTimeline != null) {
            liveScreenTimeline.stop();
            liveScreenTimeline = null;
        }
        liveGuardBtn.setText(active ? I18n.get("guard.screen.stop_live") : I18n.get("guard.screen.start_live"));
        if (active) {
            lastFrameDHash = null;
            liveScreenTimeline = new Timeline(new KeyFrame(Duration.seconds(3.5), _ -> triggerScreenGuardCapture(false)));
            liveScreenTimeline.setCycleCount(Timeline.INDEFINITE);
            liveScreenTimeline.play();
            triggerScreenGuardCapture(false);
        }
    }

    private List<String> selectedPolicyPacks() {
        List<String> packs = new ArrayList<>();
        if (packDevCheck.isSelected()) packs.add("DEVELOPER");
        if (packPrivCheck.isSelected()) packs.add("PRIVACY");
        if (packPhishCheck.isSelected()) packs.add("PHISHING");
        if (packEntCheck.isSelected()) packs.add("ENTERPRISE");
        if (packs.isEmpty()) packs.add("DEVELOPER");
        return packs;
    }

    private void triggerScreenGuardCapture(boolean manualForce) {
        if (screenScanBusy) {
            return;
        }
        boolean checkVault = optVaultPauseCheck.isSelected();
        boolean useDiff = optDiffCheck.isSelected() && !manualForce;
        boolean escalateSys2 = optSys2Check.isSelected();
        boolean engageCurtain = optCurtainCheck.isSelected();
        List<String> packs = selectedPolicyPacks();

        screenScanBusy = true;
        screenBusyBar.setVisible(true);
        screenBusyBar.setManaged(true);

        Thread.ofVirtual().name("screen-guard-tick").start(() -> {
            ThreatHeuristicsService.ProcessContext ctx = ThreatHeuristicsService.detectProcessContext(Set.of());
            if (checkVault && ctx.excludedVaultRunning() && !manualForce) {
                Platform.runLater(() -> {
                    screenScanBusy = false;
                    screenBusyBar.setVisible(false);
                    screenBusyBar.setManaged(false);
                    screenTelemetryLbl.setText("Paused: excluded password vault active ("
                            + String.join(", ", ctx.activeVaultApps()) + ")");
                });
                return;
            }

            ThreatHeuristicsService.ScreenFrame frame;
            try {
                frame = ThreatHeuristicsService.capturePrimaryScreenJpeg();
            } catch (Exception capErr) {
                Platform.runLater(() -> {
                    screenScanBusy = false;
                    screenBusyBar.setVisible(false);
                    screenBusyBar.setManaged(false);
                    screenTelemetryLbl.setText("Screen capture unavailable: " + capErr.getMessage());
                });
                return;
            }

            if (useDiff && lastFrameDHash != null
                    && ThreatHeuristicsService.hammingDistance(lastFrameDHash, frame.dHash64()) <= 2) {
                skippedFramesCount++;
                Platform.runLater(() -> {
                    screenScanBusy = false;
                    screenBusyBar.setVisible(false);
                    screenBusyBar.setManaged(false);
                    screenTelemetryLbl.setText("dHash unchanged — skipped API call (saved " + skippedFramesCount
                            + " calls) · Screen-share: " + (ctx.screenShareActive() ? ctx.activeScreenShareApps() : "none"));
                });
                return;
            }
            lastFrameDHash = frame.dHash64();

            long t0 = System.currentTimeMillis();
            DecisionAiService.Outcome out = aiService.decideScreenGuard(
                    frame.jpegBytes(), packs, escalateSys2, false);
            long elapsed = System.currentTimeMillis() - t0;

            Platform.runLater(() -> {
                screenScanBusy = false;
                screenBusyBar.setVisible(false);
                screenBusyBar.setManaged(false);
                screenTelemetryLbl.setText("Frame JPEG: " + (frame.jpegBytes().length / 1024) + " KiB · Latency: "
                        + elapsed + " ms · Skipped by dHash: " + skippedFramesCount
                        + " · Screen-share: " + (ctx.screenShareActive() ? ctx.activeScreenShareApps() : "none"));
                renderScreenGuardResult(out, engageCurtain);
            });
        });
    }

    private void renderScreenGuardResult(DecisionAiService.Outcome out, boolean engageCurtain) {
        screenMetersBox.getChildren().clear();
        screenMetersBox.getChildren().add(FxKit.label(I18n.get("guard.screen.probs"), "h2"));
        if (!out.ok() || out.payload() == null) {
            screenMetersBox.getChildren().add(FxKit.wrapped(String.valueOf(out.error()), "text-fail"));
            return;
        }
        JsonNode p = out.payload();
        double maxProb = p.path("maxProbability").asDouble();
        double sev = p.path("severityScore").asDouble();
        String category = p.path("category").asText("safe");
        String topSig = p.path("topSignal").asText("none");
        boolean critical = p.path("criticalAlert").asBoolean(false);
        boolean curtain = p.path("privacyCurtain").asBoolean(false);

        String variant = maxProb >= 0.80 ? "fail" : (maxProb >= 0.50 ? "warn" : "pass");
        HBox chips = new HBox(8,
                FxKit.chip(p.path("model").asText("gemini-decision-2"), "accent"),
                FxKit.chip("Category: " + category, variant),
                FxKit.chip(String.format(Locale.ROOT, "Severity: %.2f / 2.00", sev), variant));
        if (p.path("escalatedToSystem2").asBoolean(false)) {
            chips.getChildren().add(FxKit.chip("System 2 Verified", "warn"));
        }
        screenMetersBox.getChildren().add(chips);

        appendProbabilityBars(screenMetersBox, p.path("probabilities"));
        appendSystem2CardIfPresent(screenMetersBox, p.path("system2"));

        if (critical) {
            Toolkit.getDefaultToolkit().beep();
            String action = (curtain && engageCurtain) ? "PRIVACY_CURTAIN_ENGAGED" : "CRITICAL_ALERT_BANNER";
            recordIncident("SCREEN_GUARD", category, topSig, maxProb, sev, action);
            if (curtain && engageCurtain) {
                curtainStage.engage(topSig, category, maxProb);
            } else {
                state.toast("⚠ Screen Guard Alert: " + topSig + " (" + Math.round(maxProb * 100) + "%)");
            }
        }
    }

    private void recordIncident(String source, String category, String topSignal,
                                double maxProb, double severity, String action) {
        incidents.addFirst(new IncidentRecord(Instant.now(), source, category, topSignal, maxProb, severity, action));
        while (incidents.size() > 100) {
            incidents.removeLast();
        }
    }

    private void exportIncidentsJson() {
        if (incidents.isEmpty()) {
            state.toast("No incidents recorded yet.");
            return;
        }
        FileChooser fc = new FileChooser();
        fc.setInitialFileName("auditcraft-screen-guard-incidents.json");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("JSON SIEM Log", "*.json"));
        File f = fc.showSaveDialog(state.owner());
        if (f == null) {
            return;
        }
        Path target = f.toPath();
        Thread.ofVirtual().name("export-guard-incidents").start(() -> {
            try {
                Map<String, Object> doc = new LinkedHashMap<>();
                doc.put("schema", "auditcraft.screenguard.incidents.v1");
                doc.put("exportedAt", Instant.now().toString());
                doc.put("screenshotsStored", false);
                doc.put("incidentCount", incidents.size());
                doc.put("incidents", List.copyOf(incidents));
                String json = JsonSupport.prettyMapper().writeValueAsString(doc);
                AuditReportGeneratorService.writeSecureReport(target, json, null);
                Platform.runLater(() -> state.toast(I18n.get("toast.exported", "SIEM JSON")));
            } catch (Exception e) {
                Platform.runLater(() -> state.error("Export Error", String.valueOf(e.getMessage())));
            }
        });
    }

    // ========================================================================
    // 3. MULTIMODAL & FILE SPOOF SCANNER (PDF / AUDIO VISHING / IMAGES)
    // ========================================================================

    private void buildFilesSubView() {
        chooseFileBtn.setOnAction(_ -> {
            FileChooser fc = new FileChooser();
            File f = fc.showOpenDialog(state.owner());
            if (f != null) {
                inspectDroppedOrChosenFile(f.toPath());
            }
        });

        VBox dropCard = FxKit.card(FxIcons.icon("eye_shield", 38), dropTitleLbl, chooseFileBtn);
        dropCard.setAlignment(Pos.CENTER);
        dropCard.setPadding(new Insets(26, 20, 26, 20));
        dropCard.getStyleClass().add("interactive");

        dropCard.setOnDragOver(e -> {
            if (e.getDragboard().hasFiles()) {
                e.acceptTransferModes(TransferMode.COPY);
            }
            e.consume();
        });
        dropCard.setOnDragDropped(e -> {
            List<File> files = e.getDragboard().getFiles();
            if (files != null && !files.isEmpty()) {
                inspectDroppedOrChosenFile(files.getFirst().toPath());
                e.setDropCompleted(true);
            } else {
                e.setDropCompleted(false);
            }
            e.consume();
        });

        fileBusyBar.setMaxWidth(Double.MAX_VALUE);
        fileBusyBar.setVisible(false);
        fileBusyBar.setManaged(false);

        ScrollPane scroll = new ScrollPane(fileResultsBox);
        scroll.setFitToWidth(true);
        VBox.setVgrow(scroll, Priority.ALWAYS);

        filesPane.getChildren().addAll(dropCard, fileBusyBar, scroll);
    }

    private void inspectDroppedOrChosenFile(Path path) {
        if (fileBusy) {
            return;
        }
        fileBusy = true;
        chooseFileBtn.setDisable(true);
        fileBusyBar.setVisible(true);
        fileBusyBar.setManaged(true);

        Thread.ofVirtual().name("multimodal-asset-scan").start(() -> {
            ThreatHeuristicsService.FileInspection local;
            try {
                local = ThreatHeuristicsService.inspectFile(path);
            } catch (Exception e) {
                Platform.runLater(() -> {
                    fileBusy = false;
                    chooseFileBtn.setDisable(false);
                    fileBusyBar.setVisible(false);
                    fileBusyBar.setManaged(false);
                    state.error("File Inspection Error", String.valueOf(e.getMessage()));
                });
                return;
            }

            DecisionAiService.Outcome aiOut = null;
            if (local.supportedAiMimeType() != null && !local.spoofDetected()) {
                String warn = String.join("; ", local.warnings());
                aiOut = aiService.decideMultimodalAsset(path, local.supportedAiMimeType(), warn);
            }
            final DecisionAiService.Outcome finalAi = aiOut;
            Platform.runLater(() -> {
                fileBusy = false;
                chooseFileBtn.setDisable(false);
                fileBusyBar.setVisible(false);
                fileBusyBar.setManaged(false);
                renderFileInspection(local, finalAi);
            });
        });
    }

    private void renderFileInspection(ThreatHeuristicsService.FileInspection f, DecisionAiService.Outcome aiOut) {
        fileResultsBox.getChildren().clear();

        VBox magicCard = FxKit.card(FxKit.label(I18n.get("guard.asset.magic_header"), "h2"));
        magicCard.getStyleClass().add(f.spoofDetected() ? "stripe-fail" : "stripe-pass");

        HBox chips = new HBox(8,
                FxKit.chip(f.spoofDetected() ? "CRITICAL SPOOF / MISMATCH" : "MAGIC HEADER VERIFIED",
                        f.spoofDetected() ? "fail" : "pass"),
                FxKit.chip("Claimed: ." + (f.claimedExtension().isEmpty() ? "(none)" : f.claimedExtension()), "neutral"),
                FxKit.chip("True Magic: " + f.detectedFormat(), "accent"),
                FxKit.chip((f.sizeBytes() / 1024) + " KiB", "neutral"));
        magicCard.getChildren().add(chips);
        magicCard.getChildren().add(buildDefangedReadOnlyRow("SHA-256 (" + f.fileName() + ")", f.sha256()));

        for (String w : f.warnings()) {
            magicCard.getChildren().add(FxKit.wrapped("⚠ " + w, f.spoofDetected() ? "text-fail" : "text-warn"));
        }
        fileResultsBox.getChildren().add(magicCard);

        if (f.spoofDetected()) {
            recordIncident("FILE_SPOOF", "extension_magic_mismatch", f.detectedFormat(), 1.0, 2.0, "BLOCKED_AI_EXEC");
        }

        if (aiOut != null) {
            VBox aiCard = FxKit.card(FxKit.label(I18n.get("guard.asset.ai_header"), "h2"));
            if (aiOut.ok() && aiOut.payload() != null) {
                JsonNode p = aiOut.payload();
                double maxProb = p.path("maxProbability").asDouble();
                String variant = maxProb >= 0.80 ? "fail" : (maxProb >= 0.50 ? "warn" : "pass");
                aiCard.getStyleClass().add("fail".equals(variant) ? "stripe-fail"
                        : ("warn".equals(variant) ? "stripe-warn" : "stripe-pass"));

                HBox meta = new HBox(8,
                        FxKit.chip(p.path("model").asText("gemini-decision-2"), "accent"),
                        FxKit.chip("Modality: " + p.path("modality").asText(), "neutral"),
                        FxKit.chip("Verdict: " + p.path("verdict").asText(), variant),
                        FxKit.chip(String.format(Locale.ROOT, "Severity: %.2f / 2.00", p.path("severityScore").asDouble()), variant));
                aiCard.getChildren().add(meta);
                appendProbabilityBars(aiCard, p.path("probabilities"));
                appendSystem2CardIfPresent(aiCard, p.path("system2"));

                if (p.path("criticalAlert").asBoolean(false)) {
                    recordIncident("MULTIMODAL_" + p.path("modality").asText(),
                            p.path("verdict").asText(), f.fileName(), maxProb, p.path("severityScore").asDouble(), "ALERT_LOGGED");
                }
            } else {
                aiCard.getChildren().add(FxKit.wrapped(String.valueOf(aiOut.error()), "muted"));
            }
            fileResultsBox.getChildren().add(aiCard);
        }
    }

    // ========================================================================
    // SHARED PROBABILITY METERS & PASSIVE MONITORS
    // ========================================================================

    private static void appendProbabilityBars(VBox parent, JsonNode probsNode) {
        if (probsNode == null || !probsNode.isObject()) {
            return;
        }
        probsNode.properties().forEach(entry -> {
            String key = entry.getKey();
            double prob = entry.getValue().asDouble(0.0);
            Label nameLbl = FxKit.label(key, "mono");
            nameLbl.setMinWidth(230);
            ProgressBar bar = new ProgressBar(Math.max(0.0, Math.min(1.0, prob)));
            bar.setMaxWidth(Double.MAX_VALUE);
            HBox.setHgrow(bar, Priority.ALWAYS);
            bar.getStyleClass().add(prob >= 0.80 ? "bar-fail" : (prob >= 0.50 ? "bar-warn" : "bar-pass"));
            Label pctLbl = FxKit.label(String.format(Locale.ROOT, "%5.1f%%", prob * 100.0), "mono");
            pctLbl.setMinWidth(62);
            pctLbl.setAlignment(Pos.CENTER_RIGHT);
            HBox row = new HBox(10, nameLbl, bar, pctLbl);
            row.setAlignment(Pos.CENTER_LEFT);
            parent.getChildren().add(row);
        });
    }

    private static void appendSystem2CardIfPresent(VBox parent, JsonNode sys2) {
        if (sys2 == null || !sys2.isObject() || sys2.path("explanation").asText("").isBlank()) {
            return;
        }
        VBox box = new VBox(4,
                FxKit.label("System-2 Deep Verification (" + sys2.path("model").asText("gemini") + ")", "h2", "text-accent"),
                FxKit.wrapped(sys2.path("explanation").asText()),
                FxKit.wrapped("→ " + sys2.path("recommendedAction").asText(), "muted"));
        box.getStyleClass().addAll("well", "stripe-accent");
        parent.getChildren().add(box);
    }

    private void startPassiveMonitors() {
        // 1. Clipboard watcher (runs only when user checks Clipboard Guard)
        clipboardTimeline = new Timeline(new KeyFrame(Duration.seconds(2.5), _ -> pollClipboardIfArmed()));
        clipboardTimeline.setCycleCount(Timeline.INDEFINITE);
        clipboardTimeline.play();

        // 2. Auto-arm Screen Guard when screen-sharing process starts
        autoShareTimeline = new Timeline(new KeyFrame(Duration.seconds(8.0), _ -> {
            if (!optAutoShareCheck.isSelected() || liveGuardBtn.isSelected()) {
                return;
            }
            Thread.ofVirtual().name("screen-share-detector").start(() -> {
                ThreatHeuristicsService.ProcessContext ctx = ThreatHeuristicsService.detectProcessContext(Set.of());
                if (ctx.screenShareActive()) {
                    Platform.runLater(() -> {
                        if (!liveGuardBtn.isSelected()) {
                            liveGuardBtn.setSelected(true);
                            toggleLiveScreenGuard(true);
                            state.toast("🛡 Screen Guard auto-armed (" + String.join(", ", ctx.activeScreenShareApps()) + " detected)");
                        }
                    });
                }
            });
        }));
        autoShareTimeline.setCycleCount(Timeline.INDEFINITE);
        autoShareTimeline.play();
    }

    private void pollClipboardIfArmed() {
        if (!clipGuardCheck.isSelected()) {
            return;
        }
        String clip = Clipboard.getSystemClipboard().getString();
        if (clip == null || clip.isBlank() || clip.equals(lastClipboardSnapshot)) {
            return;
        }
        lastClipboardSnapshot = clip;
        ThreatHeuristicsService.TextThreatScan scan = ThreatHeuristicsService.scanText(clip);
        if (scan.hasSecretsOrCards()) {
            String summary = String.join(", ", scan.findings());
            clipStatusLbl.setText("⚠ Clipboard secret/card detected: " + summary);
            state.toast("⚠ Sensitive token/card in clipboard (" + summary + ") — click Wipe Clipboard");
            recordIncident("CLIPBOARD_GUARD", "credential_or_card_in_clipboard", summary, 0.95, 1.8, "WARNED_USER");
        } else if (scan.hasShortLink()) {
            String shortUrl = LinkSecurityService.extractFirstUrl(clip).orElse("");
            String defanged = LinkSecurityService.defangUrl(shortUrl);
            clipStatusLbl.setText("🔗 Short link in clipboard: " + defanged + " (unfurling safely...)");
            urlInputField.setText(defanged);
            runLinkInspection();
        } else {
            clipStatusLbl.setText("✓ Clipboard checked (clean)");
        }
    }

    public void shutdown() {
        if (clipboardTimeline != null) clipboardTimeline.stop();
        if (liveScreenTimeline != null) liveScreenTimeline.stop();
        if (autoShareTimeline != null) autoShareTimeline.stop();
        curtainStage.dismiss();
    }

    @Override
    public Parent root() {
        return root;
    }

    @Override
    public void refreshI18n() {
        titleLbl.setText(I18n.get("guard.title"));
        subtitleLbl.setText(I18n.get("guard.subtitle"));
        apiKeyBtn.setText(I18n.get("ai.key.btn"));
        tabLinksBtn.setText(I18n.get("guard.tab.links"));
        tabScreenBtn.setText(I18n.get("guard.tab.screen"));
        tabFilesBtn.setText(I18n.get("guard.tab.files"));

        urlInputField.setPromptText(I18n.get("guard.link.prompt"));
        pasteClipBtn.setText(I18n.get("guard.link.paste"));
        unfurlBtn.setText(I18n.get("guard.link.unfurl"));
        linkAiCheck.setText(I18n.get("guard.link.ai_check"));
        clipGuardCheck.setText(I18n.get("guard.link.clip_guard"));
        cleanClipBtn.setText(I18n.get("guard.link.clean_clip"));
        wipeClipBtn.setText(I18n.get("guard.link.wipe_clip"));
        nonClickableBanner.setText(I18n.get("guard.link.non_clickable_notice"));

        scanOnceBtn.setText(I18n.get("guard.screen.scan_once"));
        liveGuardBtn.setText(liveGuardBtn.isSelected()
                ? I18n.get("guard.screen.stop_live") : I18n.get("guard.screen.start_live"));
        testCurtainBtn.setText(I18n.get("guard.screen.test_curtain"));
        screenWipeClipBtn.setText(I18n.get("guard.link.wipe_clip"));
        packDevCheck.setText(I18n.get("guard.screen.pack.dev"));
        packPrivCheck.setText(I18n.get("guard.screen.pack.priv"));
        packPhishCheck.setText(I18n.get("guard.screen.pack.phish"));
        packEntCheck.setText(I18n.get("guard.screen.pack.ent"));
        optDiffCheck.setText(I18n.get("guard.screen.opt.diff"));
        optSys2Check.setText(I18n.get("guard.screen.opt.sys2"));
        optAutoShareCheck.setText(I18n.get("guard.screen.opt.autoshare"));
        optVaultPauseCheck.setText(I18n.get("guard.screen.opt.vault"));
        optCurtainCheck.setText(I18n.get("guard.screen.opt.curtain"));
        exportIncidentsBtn.setText(I18n.get("guard.screen.export_siem"));
        clearIncidentsBtn.setText(I18n.get("guard.screen.clear_log"));

        dropTitleLbl.setText(I18n.get("guard.asset.drop_title"));
        chooseFileBtn.setText(I18n.get("guard.asset.choose"));
    }
}
