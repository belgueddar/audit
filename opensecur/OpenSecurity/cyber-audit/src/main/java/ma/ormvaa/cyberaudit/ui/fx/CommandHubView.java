package ma.ormvaa.cyberaudit.ui.fx;

import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.CommandExecutionResult;
import ma.ormvaa.cyberaudit.model.OsCommandCategory;
import ma.ormvaa.cyberaudit.model.OsCommandSpec;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.service.OsCommandCatalog;

import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * JavaFX 20-Command Diagnostic Hub: allowlisted OS commands catalog, metadata card,
 * dark terminal output well, single execution, and Virtual-Thread Loom burst execution.
 */
public final class CommandHubView implements FxView {

    private static final Pattern ANSI_PATTERN = Pattern.compile("\\u001B\\[[;\\d]*[ -/]*[@-~]");
    private static final int MAX_TERMINAL_CHARS = 512_000;

    private record CategoryItem(OsCommandCategory category, String label) {
        @Override public String toString() { return label; }
    }

    private final AppState state;
    private final List<OsCommandSpec> commands = OsCommandCatalog.allCommands();
    private final VBox root = new VBox(12);

    private final Label headerTitle = FxKit.label("", "title");
    private final TextField searchField = new TextField();
    private final ComboBox<CategoryItem> categoryCombo = new ComboBox<>();
    private final Button runSingleBtn = new Button();
    private final Button runAllBtn = FxKit.primaryButton("", FxIcons.icon("play", 13));

    private final ObservableList<OsCommandSpec> baseCommands = FXCollections.observableArrayList(commands);
    private final FilteredList<OsCommandSpec> filteredCommands = new FilteredList<>(baseCommands, _ -> true);
    private final TableView<OsCommandSpec> commandTable = new TableView<>();

    private TableColumn<OsCommandSpec, String> colId;
    private TableColumn<OsCommandSpec, String> colTitle;
    private TableColumn<OsCommandSpec, String> colCat;
    private TableColumn<OsCommandSpec, String> colPriv;

    private final Label metaTitleLabel = FxKit.wrapped("", "h2");
    private final Label metaRefsLabel = FxKit.label("", "mono", "text-accent");
    private final TextField metaCmdField = new TextField();
    private final Label metaIndicatorsLabel = FxKit.wrapped("", "muted");
    private final Label metaRemediationLabel = FxKit.wrapped("", "muted");

    private final ProgressBar burstProgress = new ProgressBar(0);
    private final Label summaryLabel = FxKit.label(" ", "mono", "muted");
    private final Button copyBtn = new Button();
    private final Button clearBtn = new Button();
    private final TextArea terminalArea = FxKit.terminal(14);

    private boolean refreshingCombos = false;

    public CommandHubView(AppState state) {
        this.state = state;
        buildUi();
        state.selectCommand = this::selectCommandById;
        refreshI18n();
        if (!commandTable.getItems().isEmpty()) {
            commandTable.getSelectionModel().selectFirst();
        }
    }

    private void buildUi() {
        searchField.setPrefWidth(200);
        searchField.setPromptText("CMD_01..CMD_20");
        searchField.textProperty().addListener((_, _, _) -> applyFilter());
        categoryCombo.setOnAction(_ -> {
            if (!refreshingCombos) {
                applyFilter();
            }
        });

        runSingleBtn.setOnAction(_ -> runSelectedCommand());
        runAllBtn.setOnAction(_ -> runAllBurst());

        HBox controls = new HBox(8, searchField, categoryCombo, runSingleBtn, runAllBtn);
        controls.setAlignment(Pos.CENTER_RIGHT);
        HBox top = new HBox(10, headerTitle, FxKit.spacer(), controls);
        top.setAlignment(Pos.CENTER_LEFT);

        // Table
        colId = new TableColumn<>();
        colId.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().id()));
        colId.setCellFactory(_ -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty ? null : item);
                if (!empty) {
                    getStyleClass().remove("rule-id");
                    getStyleClass().add("rule-id");
                }
            }
        });
        colId.setPrefWidth(82);
        colId.setMaxWidth(92);

        colTitle = new TableColumn<>();
        colTitle.setCellValueFactory(c -> new SimpleStringProperty(I18n.get(c.getValue().titleKey())));
        colTitle.setPrefWidth(210);

        colCat = new TableColumn<>();
        colCat.setCellValueFactory(c -> new SimpleStringProperty(I18n.get(c.getValue().category().getI18nKey())));
        colCat.setPrefWidth(130);

        colPriv = new TableColumn<>();
        colPriv.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().requiresElevation() ? "ADMIN" : "USER"));
        colPriv.setPrefWidth(74);
        colPriv.setMaxWidth(84);

        commandTable.getColumns().add(colId);
        commandTable.getColumns().add(colTitle);
        commandTable.getColumns().add(colCat);
        commandTable.getColumns().add(colPriv);
        commandTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        SortedList<OsCommandSpec> sorted = new SortedList<>(filteredCommands);
        sorted.comparatorProperty().bind(commandTable.comparatorProperty());
        commandTable.setItems(sorted);

        commandTable.getSelectionModel().selectedItemProperty().addListener((_, _, _) -> updateMetadataCard());
        commandTable.setOnKeyPressed(e -> {
            int count = commandTable.getItems().size();
            if (count == 0) {
                return;
            }
            if (e.getCode() == KeyCode.J) {
                int next = Math.min(count - 1, commandTable.getSelectionModel().getSelectedIndex() + 1);
                commandTable.getSelectionModel().select(next);
                commandTable.scrollTo(next);
                e.consume();
            } else if (e.getCode() == KeyCode.K) {
                int prev = Math.max(0, commandTable.getSelectionModel().getSelectedIndex() - 1);
                commandTable.getSelectionModel().select(prev);
                commandTable.scrollTo(prev);
                e.consume();
            }
        });

        // Right pane: Metadata card + Terminal card
        metaCmdField.setEditable(false);
        metaCmdField.getStyleClass().add("mono");
        VBox metaCard = FxKit.card(metaTitleLabel, metaRefsLabel, metaCmdField, metaIndicatorsLabel, metaRemediationLabel);

        burstProgress.setPrefWidth(170);
        copyBtn.getStyleClass().add("btn-ghost");
        copyBtn.setOnAction(_ -> {
            String txt = terminalArea.getText();
            if (txt != null && !txt.isBlank()) {
                FxKit.copyToClipboard(txt);
                state.toast(I18n.get("toast.copied"));
            }
        });
        clearBtn.getStyleClass().add("btn-ghost");
        clearBtn.setOnAction(_ -> {
            terminalArea.clear();
            summaryLabel.setText(" ");
            burstProgress.setProgress(0);
        });

        HBox termTop = new HBox(8, burstProgress, summaryLabel, FxKit.spacer(), copyBtn, clearBtn);
        termTop.setAlignment(Pos.CENTER_LEFT);
        VBox.setVgrow(terminalArea, Priority.ALWAYS);

        VBox termCard = FxKit.card(termTop, terminalArea);
        VBox.setVgrow(termCard, Priority.ALWAYS);

        VBox rightCol = new VBox(10, metaCard, termCard);
        VBox.setVgrow(rightCol, Priority.ALWAYS);

        SplitPane split = new SplitPane(commandTable, rightCol);
        split.setDividerPositions(0.43);
        VBox.setVgrow(split, Priority.ALWAYS);

        root.getChildren().addAll(top, split);
    }

    public void selectCommandById(String cmdId) {
        if (cmdId == null) {
            return;
        }
        OsCommandSpec target = findInTable(cmdId);
        if (target == null) {
            searchField.setText("");
            if (!categoryCombo.getItems().isEmpty()) {
                categoryCombo.getSelectionModel().selectFirst();
            }
            applyFilter();
            target = findInTable(cmdId);
        }
        if (target != null) {
            commandTable.getSelectionModel().select(target);
            commandTable.scrollTo(target);
        }
    }

    private OsCommandSpec findInTable(String cmdId) {
        for (OsCommandSpec s : commandTable.getItems()) {
            if (s.id().equalsIgnoreCase(cmdId)) {
                return s;
            }
        }
        return null;
    }

    private void applyFilter() {
        String q = searchField.getText() == null ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);
        CategoryItem catItem = categoryCombo.getValue();
        OsCommandCategory expected = catItem != null ? catItem.category() : null;

        filteredCommands.setPredicate(spec -> {
            if (expected != null && spec.category() != expected) {
                return false;
            }
            if (q.isEmpty()) {
                return true;
            }
            return spec.id().toLowerCase(Locale.ROOT).contains(q)
                    || I18n.get(spec.titleKey()).toLowerCase(Locale.ROOT).contains(q);
        });
    }

    private void updateMetadataCard() {
        OsCommandSpec spec = commandTable.getSelectionModel().getSelectedItem();
        if (spec == null) {
            return;
        }
        metaTitleLabel.setText(spec.id() + " — " + I18n.get(spec.titleKey()));
        metaRefsLabel.setText(I18n.get("cmdhub.meta.refs", spec.cisRef(), spec.dgssiRef(), spec.requiresElevation()));
        metaCmdField.setText(OsPlatform.current() == OsPlatform.WINDOWS
                ? spec.windowsDisplayCmd() : spec.linuxDisplayCmd());
        metaIndicatorsLabel.setText(I18n.get("cmdhub.meta.indicators", String.join(", ", spec.criticalIndicators())));
        metaRemediationLabel.setText(I18n.get("cmdhub.meta.remediation", spec.remediationSnippet()));
    }

    private void runSelectedCommand() {
        OsCommandSpec spec = commandTable.getSelectionModel().getSelectedItem();
        if (spec == null) {
            return;
        }
        setButtonsDisabled(true);
        Thread.ofVirtual().name("cmdhub-single-" + spec.id()).start(() -> {
            try {
                CommandExecutionResult res = state.commandService.executeById(spec.id());
                Platform.runLater(() -> appendResult(res));
            } catch (Exception e) {
                Platform.runLater(() -> terminalArea.appendText("\n[ERROR] " + spec.id() + ": " + e.getMessage() + "\n"));
            } finally {
                Platform.runLater(() -> setButtonsDisabled(false));
            }
        });
    }

    private void runAllBurst() {
        setButtonsDisabled(true);
        burstProgress.setProgress(0);
        terminalArea.clear();
        AtomicInteger done = new AtomicInteger(0);
        AtomicInteger exitZero = new AtomicInteger(0);
        AtomicInteger exitNonZero = new AtomicInteger(0);
        AtomicInteger anomalyCount = new AtomicInteger(0);

        Thread.ofVirtual().name("cmdhub-loom-burst").start(() -> {
            int maxParallel = (OsPlatform.current() == OsPlatform.WINDOWS) ? 4 : 8;
            Semaphore limiter = new Semaphore(maxParallel, true);
            List<Future<CommandExecutionResult>> futures = List.of();
            try (var pool = Executors.newVirtualThreadPerTaskExecutor()) {
                futures = commands.stream()
                        .map(spec -> pool.submit(() -> {
                            limiter.acquire();
                            CommandExecutionResult r;
                            try {
                                r = state.commandService.executeById(spec.id());
                            } finally {
                                limiter.release();
                            }
                            int c = done.incrementAndGet();
                            if (r.exitCode() == 0) {
                                exitZero.incrementAndGet();
                            } else {
                                exitNonZero.incrementAndGet();
                            }
                            anomalyCount.addAndGet(r.detectedAnomalies().size());
                            Platform.runLater(() -> {
                                burstProgress.setProgress(Math.max(burstProgress.getProgress(), (double) c / commands.size()));
                                appendResult(r);
                            });
                            return r;
                        }))
                        .toList();
                for (var f : futures) {
                    f.get();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                Platform.runLater(() -> terminalArea.appendText("\n[INTERRUPTED] Burst cancelled\n"));
            } catch (Exception e) {
                Platform.runLater(() -> terminalArea.appendText("\n[ERROR] " + e.getMessage() + "\n"));
            } finally {
                for (var f : futures) {
                    if (!f.isDone()) {
                        f.cancel(true);
                    }
                }
                Platform.runLater(() -> {
                    burstProgress.setProgress((double) done.get() / Math.max(1, commands.size()));
                    summaryLabel.setText(I18n.get("cmdhub.summary",
                            commands.size(), exitZero.get(), exitNonZero.get(), anomalyCount.get()));
                    setButtonsDisabled(false);
                });
            }
        });
    }

    private void appendResult(CommandExecutionResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("────────────────────────────────────────────────────────────────────────\n");
        sb.append("[").append(r.commandId()).append("] $ ").append(r.executedCommand()).append('\n');
        sb.append("Exit=").append(r.exitCode())
                .append("  |  ").append(r.durationMs()).append(" ms");
        if (r.timedOut()) {
            sb.append("  |  TIMED OUT");
        }
        sb.append("  |  Anomalies=").append(r.detectedAnomalies()).append('\n');
        if (!r.stdout().isBlank()) {
            sb.append(stripAnsi(r.stdout())).append('\n');
        }
        if (!r.stderr().isBlank()) {
            sb.append("[STDERR]\n").append(stripAnsi(r.stderr())).append('\n');
        }
        String current = terminalArea.getText();
        String combined = (current == null ? "" : current) + sb;
        if (combined.length() > MAX_TERMINAL_CHARS) {
            combined = combined.substring(combined.length() - MAX_TERMINAL_CHARS);
        }
        terminalArea.setText(combined);
        terminalArea.positionCaret(combined.length());
    }

    private void setButtonsDisabled(boolean disabled) {
        runSingleBtn.setDisable(disabled);
        runAllBtn.setDisable(disabled);
    }

    public static String stripAnsi(String input) {
        return input == null ? "" : ANSI_PATTERN.matcher(input).replaceAll("");
    }

    @Override
    public Parent root() {
        return root;
    }

    @Override
    public void refreshI18n() {
        headerTitle.setText(I18n.get("cmdhub.title"));
        runSingleBtn.setText(I18n.get("cmdhub.run_single"));
        runAllBtn.setText(I18n.get("cmdhub.run_all"));
        copyBtn.setText(I18n.get("cmdhub.copy_output"));
        clearBtn.setText(I18n.get("cmdhub.clear_output"));

        OsCommandCategory prev = categoryCombo.getValue() != null ? categoryCombo.getValue().category() : null;
        refreshingCombos = true;
        try {
            categoryCombo.getItems().clear();
            categoryCombo.getItems().add(new CategoryItem(null, I18n.get("cmdhub.all_categories")));
            for (OsCommandCategory c : OsCommandCategory.values()) {
                categoryCombo.getItems().add(new CategoryItem(c, I18n.get(c.getI18nKey())));
            }
            CategoryItem toSelect = categoryCombo.getItems().getFirst();
            if (prev != null) {
                for (CategoryItem item : categoryCombo.getItems()) {
                    if (item.category() == prev) {
                        toSelect = item;
                        break;
                    }
                }
            }
            categoryCombo.getSelectionModel().select(toSelect);
        } finally {
            refreshingCombos = false;
        }

        colId.setText(I18n.get("cmdhub.col.id"));
        colTitle.setText(I18n.get("cmdhub.col.title"));
        colCat.setText(I18n.get("cmdhub.col.cat"));
        colPriv.setText(I18n.get("cmdhub.col.priv"));

        commandTable.refresh();
        applyFilter();
        updateMetadataCard();
    }
}
