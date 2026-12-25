package ma.ormvaa.cyberaudit.ui.fx;

import com.fasterxml.jackson.databind.JsonNode;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.service.DecisionAiService;

/**
 * Modal JavaFX dialog allowing users to securely enroll, update, or clear their Google AI Studio
 * Gemini API key directly from the desktop app. The secret is passed over the local desktop pipe
 * to the Python decision host, which encrypts it via Windows DPAPI or stores it with chmod 0600 on Linux.
 */
public final class GeminiApiKeyDialog {

    private GeminiApiKeyDialog() {
    }

    public static void show(AppState state, DecisionAiService service, Runnable onUpdated) {
        Stage dialog = new Stage();
        if (state != null && state.owner() != null) {
            dialog.initOwner(state.owner());
        }
        dialog.initModality(Modality.WINDOW_MODAL);
        dialog.setTitle(I18n.get("ai.key.dialog.title"));
        dialog.setResizable(false);

        Label header = FxKit.label(I18n.get("ai.key.dialog.title"), "h1");
        Label subtitle = FxKit.wrapped(I18n.get("ai.key.dialog.subtitle"), "subtitle");

        Label statusChip = FxKit.chip(I18n.get("ai.key.status.checking"), "neutral");
        Label pathLbl = FxKit.wrapped("", "mono", "muted");
        HBox statusRow = new HBox(10, statusChip, FxKit.spacer());
        statusRow.setAlignment(Pos.CENTER_LEFT);

        Label keyLbl = FxKit.label(I18n.get("ai.key.field.label"), "h2");
        PasswordField keyField = new PasswordField();
        keyField.setPromptText(I18n.get("ai.key.field.prompt"));

        Label decisionModelLbl = FxKit.label(I18n.get("ai.key.decision_model.label"), "subtitle");
        TextField decisionModelField = new TextField("gemini-decision-2");
        Label flashModelLbl = FxKit.label(I18n.get("ai.key.flash_model.label"), "subtitle");
        TextField flashModelField = new TextField("gemini-3.5-flash-lite");

        VBox decisionCol = new VBox(4, decisionModelLbl, decisionModelField);
        VBox flashCol = new VBox(4, flashModelLbl, flashModelField);
        HBox.setHgrow(decisionCol, Priority.ALWAYS);
        HBox.setHgrow(flashCol, Priority.ALWAYS);
        HBox modelsRow = new HBox(10, decisionCol, flashCol);

        Label securityNote = FxKit.wrapped(I18n.get("ai.key.security_note"), "muted");
        Label feedbackLbl = FxKit.wrapped("", "subtitle");
        ProgressBar busyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
        busyBar.setMaxWidth(Double.MAX_VALUE);
        busyBar.setVisible(false);
        busyBar.setManaged(false);

        Button saveBtn = FxKit.primaryButton(I18n.get("ai.key.btn.save"), FxIcons.icon("check", 13));
        Button clearBtn = new Button(I18n.get("ai.key.btn.clear"));
        Button closeBtn = new Button(I18n.get("ai.key.btn.close"));
        closeBtn.setOnAction(_ -> dialog.close());

        HBox actions = new HBox(8, clearBtn, FxKit.spacer(), closeBtn, saveBtn);
        actions.setAlignment(Pos.CENTER_RIGHT);

        VBox formCard = FxKit.card(statusRow, pathLbl, keyLbl, keyField, modelsRow, securityNote);
        VBox root = new VBox(12, header, subtitle, formCard, busyBar, feedbackLbl, actions);
        root.getStyleClass().add("app-root");
        root.setPadding(new Insets(18));
        root.setPrefWidth(560);

        Runnable setBusy = () -> {
            busyBar.setVisible(true);
            busyBar.setManaged(true);
            saveBtn.setDisable(true);
            clearBtn.setDisable(true);
        };

        java.util.function.Consumer<DecisionAiService.Outcome> applyStatus = out -> {
            busyBar.setVisible(false);
            busyBar.setManaged(false);
            saveBtn.setDisable(false);
            clearBtn.setDisable(false);
            if (!out.ok() || out.payload() == null) {
                setChip(statusChip, I18n.get("ai.key.status.unavailable"), "fail");
                feedbackLbl.setText(out.error() == null ? I18n.get("ai.error.generic") : out.error());
                return;
            }
            JsonNode p = out.payload();
            boolean disabled = p.path("disabled").asBoolean(false);
            boolean configured = p.path("configured").asBoolean(false);
            String storage = p.path("storage").asText("none");
            String cfgPath = p.path("configPath").asText("");
            String gm = p.path("geminiModel").asText("");
            String dm = p.path("decisionModel").asText("");
            if (!gm.isBlank()) {
                flashModelField.setText(gm);
            }
            if (!dm.isBlank()) {
                decisionModelField.setText(dm);
            }
            pathLbl.setText(cfgPath.isBlank() ? "" : I18n.get("ai.key.config_path", cfgPath));

            if (disabled) {
                setChip(statusChip, I18n.get("ai.key.status.disabled"), "fail");
                saveBtn.setDisable(true);
            } else if (configured) {
                String storageLabel = switch (storage) {
                    case "dpapi" -> "Windows DPAPI";
                    case "file" -> "chmod 0600";
                    case "env" -> "ENV";
                    default -> storage;
                };
                setChip(statusChip, I18n.get("ai.key.status.configured", storageLabel), "pass");
            } else {
                setChip(statusChip, I18n.get("ai.key.status.missing"), "warn");
            }
        };

        saveBtn.setOnAction(_ -> {
            String rawKey = keyField.getText() == null ? "" : keyField.getText().trim();
            if (rawKey.isEmpty()) {
                feedbackLbl.setText(I18n.get("ai.key.error.empty"));
                return;
            }
            String gm = flashModelField.getText() == null ? "" : flashModelField.getText().trim();
            String dm = decisionModelField.getText() == null ? "" : decisionModelField.getText().trim();
            setBusy.run();
            feedbackLbl.setText(I18n.get("ai.key.status.saving"));
            Thread.ofVirtual().name("ai-key-save").start(() -> {
                DecisionAiService.Outcome out = service.saveApiKey(rawKey, gm, dm);
                Platform.runLater(() -> {
                    applyStatus.accept(out);
                    if (out.ok()) {
                        keyField.clear();
                        feedbackLbl.setText(I18n.get("ai.key.saved"));
                        if (state != null) {
                            state.toast(I18n.get("ai.key.saved"));
                        }
                        if (onUpdated != null) {
                            onUpdated.run();
                        }
                    } else {
                        feedbackLbl.setText(out.error() == null ? I18n.get("ai.error.generic") : out.error());
                    }
                });
            });
        });

        clearBtn.setOnAction(_ -> {
            setBusy.run();
            feedbackLbl.setText("");
            Thread.ofVirtual().name("ai-key-clear").start(() -> {
                DecisionAiService.Outcome out = service.clearApiKey();
                Platform.runLater(() -> {
                    applyStatus.accept(out);
                    if (out.ok()) {
                        keyField.clear();
                        feedbackLbl.setText(I18n.get("ai.key.cleared"));
                        if (state != null) {
                            state.toast(I18n.get("ai.key.cleared"));
                        }
                        if (onUpdated != null) {
                            onUpdated.run();
                        }
                    }
                });
            });
        });

        keyField.setOnAction(_ -> saveBtn.fire());

        Scene scene = new Scene(root);
        FxTheme.install(scene);
        scene.addEventFilter(KeyEvent.KEY_PRESSED, ev -> {
            if (ev.getCode() == KeyCode.ESCAPE) {
                dialog.close();
                ev.consume();
            }
        });
        dialog.setScene(scene);

        setBusy.run();
        Thread.ofVirtual().name("ai-key-status").start(() -> {
            DecisionAiService.Outcome out = service.getConfigStatus();
            Platform.runLater(() -> applyStatus.accept(out));
        });

        dialog.showAndWait();
    }

    private static void setChip(Label chip, String text, String variant) {
        chip.setText(text);
        chip.getStyleClass().removeAll("chip-pass", "chip-warn", "chip-fail", "chip-neutral", "chip-accent");
        chip.getStyleClass().add("chip-" + variant);
    }
}
