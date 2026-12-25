package ma.ormvaa.cyberaudit.ui.fx;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.image.Image;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyCodeCombination;
import javafx.scene.input.KeyCombination;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsCommandSpec;
import ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor;
import ma.ormvaa.cyberaudit.probe.OsProbeExecutor;
import ma.ormvaa.cyberaudit.service.AuditEvaluatorService;
import ma.ormvaa.cyberaudit.service.AuditReportGeneratorService;
import ma.ormvaa.cyberaudit.service.AuditRuleCatalog;
import ma.ormvaa.cyberaudit.service.BrowserExtensionAuditService;
import ma.ormvaa.cyberaudit.service.CommandExecutionService;
import ma.ormvaa.cyberaudit.service.EndpointTelemetryService;
import ma.ormvaa.cyberaudit.service.GuiElevation;
import ma.ormvaa.cyberaudit.service.OsCommandCatalog;
import ma.ormvaa.cyberaudit.service.ParallelAuditScannerService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Primary JavaFX 25 LTS desktop application shell for AuditCraft:
 * Left navigation rail, simulation watermark banner, 5 workspace pages (including AI Decision),
 * Ctrl+K command palette overlay, transient toast notifications, and live theme/i18n switching.
 */
public final class AuditApp extends Application {

    private static final Logger LOG = LoggerFactory.getLogger(AuditApp.class);

    public static final String VIEW_POSTURE  = "POSTURE";
    public static final String VIEW_COMMANDS = "COMMANDS";
    public static final String VIEW_HISTORY  = "HISTORY";
    public static final String VIEW_ENDPOINT = "ENDPOINT";
    public static final String VIEW_AI       = "AI_DECISION";
    public static final String VIEW_GUARD    = "THREAT_GUARD";

    private static volatile AppState prebuiltState;

    private AppState state;
    private Stage primaryStage;
    private final Runnable localeListener = () -> Platform.runLater(this::refreshI18n);

    // Sidebar controls
    private final Button navPostureBtn  = new Button();
    private final Button navCommandsBtn = new Button();
    private final Button navHistoryBtn  = new Button();
    private final Button navEndpointBtn = new Button();
    private final Button navAiBtn       = new Button();
    private final Button navGuardBtn    = new Button();
    private final Label navSectionLabel = new Label();
    private final Button quickJumpBtn   = new Button();
    private final Label privilegeBadge  = new Label();
    private final Button themeToggleBtn = new Button();
    private final Button langToggleBtn  = new Button();

    // Workspace shell
    private final Label simWatermarkBanner = new Label();
    private final Label privBannerText = new Label();
    private final Button elevateBtn = new Button();
    private final HBox privBanner = new HBox(12, privBannerText, elevateBtn);
    private final StackPane workspaceStack = new StackPane();
    private final StackPane rootStack = new StackPane();
    private final CommandPaletteOverlay paletteOverlay = new CommandPaletteOverlay();

    private final Map<String, FxView> views = new LinkedHashMap<>();
    private final Map<String, Button> navButtons = new LinkedHashMap<>();
    private PostureView postureView;
    private ThreatGuardView threatGuardView;
    private String activeView = VIEW_POSTURE;

    /** Launches the JavaFX desktop UI with services pre-initialized off the FX thread. */
    public static void launchDesktop(AppState state) {
        prebuiltState = state;
        Application.launch(AuditApp.class);
    }

    @Override
    public void start(Stage stage) {
        this.primaryStage = stage;
        this.state = prebuiltState != null ? prebuiltState : createDefaultState();

        BorderPane shell = buildShell(stage);
        rootStack.getStyleClass().add("app-root");
        rootStack.getChildren().addAll(shell, paletteOverlay);

        Scene scene = new Scene(rootStack, 1380, 880);
        FxTheme.install(scene);
        registerShortcuts(scene);

        applyWindowIcons(stage);
        stage.setMinWidth(1080);
        stage.setMinHeight(700);
        stage.setScene(scene);

        I18n.addLocaleChangeListener(localeListener);
        FxTheme.darkProperty().addListener((_, _, _) -> updateThemeButton());

        stage.setOnHidden(_ -> {
            I18n.removeLocaleChangeListener(localeListener);
            if (threatGuardView != null) {
                threatGuardView.shutdown();
            }
            state.shutdown();
            Platform.exit();
        });

        refreshI18n();
        selectView(VIEW_POSTURE);
        stage.show();
        GuiElevation.signalElevatedReady();

        state.loadInitialEndpointProfileAsync();
    }

    /** Builds the main BorderPane shell; exposed package-privately so headless tests can verify view wiring. */
    BorderPane buildShell(Stage ownerWindow) {
        state.bindShell(ownerWindow, this::selectView, msg -> FxKit.toast(rootStack, msg));

        postureView = new PostureView(state);
        views.put(VIEW_POSTURE, postureView);
        views.put(VIEW_COMMANDS, new CommandHubView(state));
        views.put(VIEW_HISTORY, new HistoryView(state));
        views.put(VIEW_ENDPOINT, new EndpointView(state));
        views.put(VIEW_AI, new DecisionAiView(state));
        threatGuardView = new ThreatGuardView(state);
        views.put(VIEW_GUARD, threatGuardView);

        for (FxView v : views.values()) {
            v.root().setVisible(false);
            v.root().setManaged(false);
            workspaceStack.getChildren().add(v.root());
        }
        workspaceStack.setPadding(new Insets(18, 22, 20, 22));

        simWatermarkBanner.getStyleClass().add("sim-banner");
        simWatermarkBanner.setMaxWidth(Double.MAX_VALUE);
        simWatermarkBanner.setVisible(false);
        simWatermarkBanner.setManaged(false);

        privBanner.getStyleClass().add("priv-banner");
        privBanner.setAlignment(Pos.CENTER_LEFT);
        privBanner.setMaxWidth(Double.MAX_VALUE);
        privBanner.setVisible(false);
        privBanner.setManaged(false);
        privBannerText.getStyleClass().add("priv-banner-text");
        HBox.setHgrow(privBannerText, Priority.ALWAYS);
        elevateBtn.getStyleClass().add("priv-elevate-btn");
        elevateBtn.setOnAction(_ -> relaunchElevated());

        VBox banners = new VBox(8, simWatermarkBanner, privBanner);
        banners.getStyleClass().add("banner-stack");
        VBox rightColumn = new VBox(0, banners, workspaceStack);
        VBox.setVgrow(workspaceStack, Priority.ALWAYS);

        BorderPane border = new BorderPane();
        border.setLeft(buildSidebar());
        border.setCenter(rightColumn);

        state.currentReport.addListener((_, _, rep) -> onReportUpdated(rep));
        state.endpoint.addListener((_, _, ep) -> {
            updatePrivilegeBadge(ep);
            updatePrivilegeBanner(ep);
        });

        return border;
    }

    private VBox buildSidebar() {
        VBox sidebar = new VBox(14);
        sidebar.getStyleClass().add("sidebar");
        sidebar.setPrefWidth(248);
        sidebar.setMinWidth(228);

        Label brandTitle = FxKit.label("AuditCraft", "brand-title");
        Label brandVer = FxKit.label("v2.1.0  ·  Endpoint auditor", "brand-version");
        VBox brandText = new VBox(2, brandTitle, brandVer);
        StackPane brandMark = new StackPane(FxIcons.icon("shield", 22, "graphic-stroke"));
        brandMark.getStyleClass().add("brand-mark");
        brandMark.setMinSize(40, 40);
        brandMark.setPrefSize(40, 40);
        brandMark.setMaxSize(40, 40);
        HBox brand = new HBox(12, brandMark, brandText);
        brand.setAlignment(Pos.CENTER_LEFT);
        brand.setPadding(new Insets(2, 4, 10, 4));

        // Navigation items
        configureNavButton(navPostureBtn, "shield", VIEW_POSTURE);
        configureNavButton(navCommandsBtn, "terminal", VIEW_COMMANDS);
        configureNavButton(navHistoryBtn, "history", VIEW_HISTORY);
        configureNavButton(navEndpointBtn, "network", VIEW_ENDPOINT);
        configureNavButton(navAiBtn, "sparkles", VIEW_AI);
        configureNavButton(navGuardBtn, "eye_shield", VIEW_GUARD);

        navSectionLabel.getStyleClass().add("section-label");
        VBox navList = new VBox(4, navSectionLabel, navPostureBtn, navCommandsBtn, navHistoryBtn, navEndpointBtn, navAiBtn, navGuardBtn);

        Region glue = new Region();
        VBox.setVgrow(glue, Priority.ALWAYS);

        // Bottom dock
        quickJumpBtn.setGraphic(FxIcons.icon("search", 14));
        quickJumpBtn.setMaxWidth(Double.MAX_VALUE);
        quickJumpBtn.setAlignment(Pos.CENTER_LEFT);
        quickJumpBtn.getStyleClass().add("dock-btn");
        quickJumpBtn.setOnAction(_ -> openCommandPalette());

        privilegeBadge.getStyleClass().add("privilege-badge");
        privilegeBadge.setMaxWidth(Double.MAX_VALUE);

        themeToggleBtn.setMaxWidth(Double.MAX_VALUE);
        themeToggleBtn.getStyleClass().add("dock-btn");
        themeToggleBtn.setOnAction(_ -> FxTheme.toggle());

        langToggleBtn.setGraphic(FxIcons.icon("globe", 13));
        langToggleBtn.getStyleClass().add("dock-btn");
        langToggleBtn.setMaxWidth(Double.MAX_VALUE);
        langToggleBtn.setOnAction(_ -> I18n.toggleLanguage());

        GridPane toggles = new GridPane();
        toggles.setHgap(6);
        javafx.scene.layout.ColumnConstraints c1 = new javafx.scene.layout.ColumnConstraints();
        c1.setPercentWidth(50);
        javafx.scene.layout.ColumnConstraints c2 = new javafx.scene.layout.ColumnConstraints();
        c2.setPercentWidth(50);
        toggles.getColumnConstraints().addAll(c1, c2);
        toggles.add(themeToggleBtn, 0, 0);
        toggles.add(langToggleBtn, 1, 0);

        VBox dock = new VBox(8, quickJumpBtn, privilegeBadge, toggles);

        sidebar.getChildren().addAll(brand, navList, glue, dock);
        return sidebar;
    }

    private void configureNavButton(Button btn, String iconName, String viewId) {
        btn.getStyleClass().remove("button");
        btn.getStyleClass().add("nav-btn");
        btn.setGraphic(FxIcons.icon(iconName, 16, "nav-icon"));
        btn.setMaxWidth(Double.MAX_VALUE);
        btn.setOnAction(_ -> selectView(viewId));
        navButtons.put(viewId, btn);
    }

    public void selectView(String viewId) {
        if (!views.containsKey(viewId)) {
            return;
        }
        this.activeView = viewId;
        for (Map.Entry<String, FxView> entry : views.entrySet()) {
            boolean show = entry.getKey().equals(viewId);
            entry.getValue().root().setVisible(show);
            entry.getValue().root().setManaged(show);
        }
        for (Map.Entry<String, Button> entry : navButtons.entrySet()) {
            entry.getValue().getStyleClass().remove("active");
            if (entry.getKey().equals(viewId)) {
                entry.getValue().getStyleClass().add("active");
            }
        }
    }

    private void onReportUpdated(AuditReport report) {
        if (report == null) {
            return;
        }
        boolean sim = report.isSimulated();
        simWatermarkBanner.setVisible(sim);
        simWatermarkBanner.setManaged(sim);
        if (sim) {
            simWatermarkBanner.setText(I18n.get("app.sim.banner", report.simulationReason()));
        }
        int issues = report.failedCount() + report.errorCount();
        navPostureBtn.setText(issues > 0 ? I18n.get("nav.posture") + "  [" + issues + "]" : I18n.get("nav.posture"));
    }

    private void updatePrivilegeBadge(EndpointProfile ep) {
        if (ep == null) {
            return;
        }
        privilegeBadge.getStyleClass().remove("elevated");
        if (ep.elevated()) {
            privilegeBadge.getStyleClass().add("elevated");
            privilegeBadge.setText(I18n.get("priv.badge.elevated"));
            privilegeBadge.setTooltip(new Tooltip(I18n.get("app.priv.elevated")));
        } else {
            privilegeBadge.setText(I18n.get("priv.badge.standard"));
            privilegeBadge.setTooltip(new Tooltip(I18n.get("app.priv.standard")));
        }
        updatePrivilegeBanner(ep);
    }

    private void updatePrivilegeBanner(EndpointProfile ep) {
        boolean show = ep != null && !ep.elevated();
        privBanner.setVisible(show);
        privBanner.setManaged(show);
        if (show) {
            privBannerText.setText(I18n.get("app.priv.banner"));
            elevateBtn.setText(I18n.get("app.priv.elevate"));
            elevateBtn.setVisible(GuiElevation.supportedOnCurrentPlatform());
            elevateBtn.setManaged(GuiElevation.supportedOnCurrentPlatform());
        }
    }

    private void relaunchElevated() {
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION,
                I18n.get("app.priv.elevate.confirm"), ButtonType.YES, ButtonType.NO);
        confirm.setHeaderText(I18n.get("app.priv.elevate"));
        if (confirm.showAndWait().orElse(ButtonType.NO) != ButtonType.YES) {
            return;
        }
        elevateBtn.setDisable(true);
        Thread.ofVirtual().name("gui-elevate-monitor").start(() -> {
            GuiElevation.LaunchHandle handle = null;
            try {
                handle = GuiElevation.startRelaunchManaged();
                Process proc = handle.process();
                if (handle.readyFile() != null) {
                    // Linux pkexec: wait until the elevated GUI signals readiness after stage.show(),
                    // or pkexec/child exits early (e.g. cancelled or display error).
                    long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(120);
                    while (System.nanoTime() < deadline) {
                        if (GuiElevation.isElevatedReady(handle.readyFile())) {
                            cleanupTemp(handle.readyFile());
                            cleanupTemp(handle.logFile());
                            Platform.runLater(() -> {
                                if (primaryStage != null) {
                                    primaryStage.close();
                                }
                            });
                            return;
                        }
                        if (!proc.isAlive()) {
                            int code = proc.exitValue();
                            String detail = GuiElevation.readDiagnosticTail(handle.logFile());
                            cleanupTemp(handle.readyFile());
                            cleanupTemp(handle.logFile());
                            String reason = (detail != null && !detail.isBlank())
                                    ? detail
                                    : ("exit " + code);
                            Platform.runLater(() -> {
                                elevateBtn.setDisable(false);
                                if (code != 126) {
                                    state.toast(I18n.get("cli.elevate.failed", reason));
                                }
                            });
                            return;
                        }
                        Thread.sleep(200);
                    }
                    cleanupTemp(handle.readyFile());
                    Platform.runLater(() -> elevateBtn.setDisable(false));
                } else {
                    // Windows Start-Process -Verb RunAs returns immediately once UAC completes.
                    boolean done = proc.waitFor(60, java.util.concurrent.TimeUnit.SECONDS);
                    int code = done ? proc.exitValue() : -1;
                    Platform.runLater(() -> {
                        if (code == 0) {
                            if (primaryStage != null) {
                                primaryStage.close();
                            }
                        } else {
                            elevateBtn.setDisable(false);
                            state.toast(I18n.get("cli.elevate.failed", "UAC exit " + code));
                        }
                    });
                }
            } catch (Exception e) {
                if (handle != null) {
                    cleanupTemp(handle.readyFile());
                    cleanupTemp(handle.logFile());
                }
                Platform.runLater(() -> {
                    elevateBtn.setDisable(false);
                    state.toast(I18n.get("cli.elevate.failed", e.getMessage()));
                });
            }
        });
    }

    private static void cleanupTemp(java.nio.file.Path path) {
        if (path != null) {
            try {
                java.nio.file.Files.deleteIfExists(path);
            } catch (Exception ignored) {
            }
        }
    }

    private void updateThemeButton() {
        boolean dark = FxTheme.isDark();
        themeToggleBtn.setText(dark ? I18n.get("app.theme.light") : I18n.get("app.theme.dark"));
        themeToggleBtn.setGraphic(FxIcons.icon(dark ? "sun" : "moon", 13));
    }

    public void refreshI18n() {
        if (primaryStage != null) {
            primaryStage.setTitle(I18n.get("app.title") + " — " + I18n.get("app.subtitle"));
        }
        AuditReport rep = state.currentReport.get();
        int issues = rep == null ? 0 : rep.failedCount() + rep.errorCount();
        navPostureBtn.setText(issues > 0 ? I18n.get("nav.posture") + "  [" + issues + "]" : I18n.get("nav.posture"));
        navCommandsBtn.setText(I18n.get("nav.commands"));
        navHistoryBtn.setText(I18n.get("nav.history"));
        navEndpointBtn.setText(I18n.get("nav.endpoint"));
        navAiBtn.setText(I18n.get("nav.ai"));
        navGuardBtn.setText(I18n.get("nav.guard"));
        navSectionLabel.setText(I18n.get("nav.section.workspace"));

        quickJumpBtn.setText(I18n.get("nav.quick_jump") + "   Ctrl+K");
        updateThemeButton();
        langToggleBtn.setText(I18n.get("app.lang.current"));

        if (rep != null && rep.isSimulated()) {
            simWatermarkBanner.setText(I18n.get("app.sim.banner", rep.simulationReason()));
        }
        if (state.endpoint.get() != null) {
            updatePrivilegeBadge(state.endpoint.get());
        } else {
            privilegeBadge.setText(I18n.get("priv.badge.standard"));
            updatePrivilegeBanner(null);
        }
        if (privBanner.isVisible()) {
            privBannerText.setText(I18n.get("app.priv.banner"));
            elevateBtn.setText(I18n.get("app.priv.elevate"));
        }

        for (FxView v : views.values()) {
            v.refreshI18n();
        }
    }

    private void registerShortcuts(Scene scene) {
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.K, KeyCombination.SHORTCUT_DOWN), this::openCommandPalette);
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.R, KeyCombination.SHORTCUT_DOWN), state::runSelectedScan);
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.F5), state::runSelectedScan);
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.T, KeyCombination.SHORTCUT_DOWN), FxTheme::toggle);
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.DIGIT1, KeyCombination.SHORTCUT_DOWN), () -> selectView(VIEW_POSTURE));
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.DIGIT2, KeyCombination.SHORTCUT_DOWN), () -> selectView(VIEW_COMMANDS));
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.DIGIT3, KeyCombination.SHORTCUT_DOWN), () -> selectView(VIEW_HISTORY));
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.DIGIT4, KeyCombination.SHORTCUT_DOWN), () -> selectView(VIEW_ENDPOINT));
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.DIGIT5, KeyCombination.SHORTCUT_DOWN), () -> selectView(VIEW_AI));
        scene.getAccelerators().put(new KeyCodeCombination(KeyCode.DIGIT6, KeyCombination.SHORTCUT_DOWN), () -> selectView(VIEW_GUARD));

        scene.addEventFilter(KeyEvent.KEY_PRESSED, e -> {
            if (e.getCode() == KeyCode.ESCAPE) {
                if (paletteOverlay.isOpen()) {
                    paletteOverlay.close();
                    e.consume();
                } else if (VIEW_POSTURE.equals(activeView) && postureView != null && postureView.hasActiveFilters()) {
                    postureView.resetFilters();
                    e.consume();
                }
            }
        });
    }

    private void openCommandPalette() {
        List<CommandPaletteOverlay.PaletteItem> items = new ArrayList<>();
        String gViews = I18n.get("palette.group.views");
        String gActions = I18n.get("palette.group.actions");
        String gRules = I18n.get("palette.group.rules");
        String gCmds = I18n.get("palette.group.commands");

        items.add(new CommandPaletteOverlay.PaletteItem(gViews, I18n.get("nav.posture"), "CIS v8 / DGSSI Matrix", "Ctrl+1", () -> selectView(VIEW_POSTURE)));
        items.add(new CommandPaletteOverlay.PaletteItem(gViews, I18n.get("nav.commands"), "Allowlisted OS Diagnostics", "Ctrl+2", () -> selectView(VIEW_COMMANDS)));
        items.add(new CommandPaletteOverlay.PaletteItem(gViews, I18n.get("nav.history"), "Snapshots & Deltas", "Ctrl+3", () -> selectView(VIEW_HISTORY)));
        items.add(new CommandPaletteOverlay.PaletteItem(gViews, I18n.get("nav.endpoint"), "OSHI FFM Hardware & NICs", "Ctrl+4", () -> selectView(VIEW_ENDPOINT)));
        items.add(new CommandPaletteOverlay.PaletteItem(gViews, I18n.get("nav.ai"), "Python 3 Decision Host (Gemini)", "Ctrl+5", () -> selectView(VIEW_AI)));
        items.add(new CommandPaletteOverlay.PaletteItem(gViews, I18n.get("nav.guard"), "Link Unfurler, Screen Guard & Vishing (Decision 2)", "Ctrl+6", () -> selectView(VIEW_GUARD)));

        items.add(new CommandPaletteOverlay.PaletteItem(gActions, I18n.get("btn.scan"), "Virtual Threads Scan", "Ctrl+R", state::runSelectedScan));
        items.add(new CommandPaletteOverlay.PaletteItem(gActions,
                FxTheme.isDark() ? I18n.get("app.theme.light") : I18n.get("app.theme.dark"),
                "Switch Light / Dark Mode", "Ctrl+T", FxTheme::toggle));
        items.add(new CommandPaletteOverlay.PaletteItem(gActions, I18n.get("app.lang.toggle"), "Switch FR / EN", "I18N", I18n::toggleLanguage));
        items.add(new CommandPaletteOverlay.PaletteItem(gActions, I18n.get("btn.export_html"), "XSS-Safe HTML5 Report", "HTML", () -> state.exportReport(state.currentReport.get(), "html")));
        items.add(new CommandPaletteOverlay.PaletteItem(gActions, I18n.get("btn.export_json"), "SIEM JSON Report", "JSON", () -> state.exportReport(state.currentReport.get(), "json")));
        items.add(new CommandPaletteOverlay.PaletteItem(gActions, I18n.get("btn.export_sarif"), "OASIS SARIF 2.1.0", "SARIF", () -> state.exportReport(state.currentReport.get(), "sarif")));

        for (AuditRuleDefinition def : AuditRuleCatalog.allRules()) {
            items.add(new CommandPaletteOverlay.PaletteItem(
                    gRules,
                    def.id().getCode() + " — " + I18n.get(def.titleKey()),
                    def.cisControlRef() + " · " + def.dgssiRef(),
                    def.weight() + "%",
                    () -> state.jumpToRule.accept(def.id())));
        }
        for (OsCommandSpec spec : OsCommandCatalog.allCommands()) {
            items.add(new CommandPaletteOverlay.PaletteItem(
                    gCmds,
                    spec.id() + " — " + I18n.get(spec.titleKey()),
                    spec.cisRef() + " · " + spec.dgssiRef(),
                    spec.requiresElevation() ? "ADMIN" : "USER",
                    () -> {
                        selectView(VIEW_COMMANDS);
                        state.selectCommand.accept(spec.id());
                    }));
        }

        paletteOverlay.open(items);
    }

    private static void applyWindowIcons(Stage stage) {
        for (String path : List.of("/icons/app-icon-32.png", "/icons/app-icon.png")) {
            try (InputStream is = AuditApp.class.getResourceAsStream(path)) {
                if (is != null) {
                    stage.getIcons().add(new Image(is));
                }
            } catch (Exception ex) {
                LOG.debug("Stage icon load skipped {}: {}", path, ex.getMessage());
            }
        }
    }

    private static AppState createDefaultState() {
        OsProbeExecutor probeExecutor = new DefaultOsProbeExecutor();
        BrowserExtensionAuditService browserAuditService = new BrowserExtensionAuditService(probeExecutor);
        EndpointTelemetryService telemetryService = new EndpointTelemetryService(probeExecutor);
        AuditEvaluatorService evaluatorService = new AuditEvaluatorService(probeExecutor, browserAuditService);
        ParallelAuditScannerService scannerService = new ParallelAuditScannerService(evaluatorService, telemetryService);
        AuditReportGeneratorService reportGenerator = new AuditReportGeneratorService();
        CommandExecutionService commandService = new CommandExecutionService(probeExecutor, browserAuditService);
        return new AppState(scannerService, telemetryService, reportGenerator, commandService);
    }
}
