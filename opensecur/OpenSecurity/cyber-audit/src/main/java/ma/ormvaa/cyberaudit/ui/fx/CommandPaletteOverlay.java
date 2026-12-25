package ma.ormvaa.cyberaudit.ui.fx;

import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import ma.ormvaa.cyberaudit.i18n.I18n;

import java.util.List;
import java.util.Locale;

/**
 * Floating JavaFX Ctrl+K Command Palette modal overlay for instant keyboard navigation
 * across Views, Actions, 15 CIS/DGSSI Rules, and 20 Diagnostic Commands.
 */
public final class CommandPaletteOverlay extends StackPane {

    public record PaletteItem(String group, String title, String subtitle, String badge, Runnable action) {
    }

    private List<PaletteItem> allItems = List.of();
    private final ObservableList<PaletteItem> filtered = FXCollections.observableArrayList();
    private final TextField queryField = new TextField();
    private final ListView<PaletteItem> resultList = new ListView<>(filtered);
    private final Label hintLabel = FxKit.label("", "subtitle");

    public CommandPaletteOverlay() {
        getStyleClass().add("palette-scrim");
        setVisible(false);
        setManaged(false);

        VBox dialog = new VBox(8);
        dialog.getStyleClass().add("palette");
        dialog.setPadding(new Insets(14));
        dialog.setMaxWidth(600);
        dialog.setMaxHeight(440);
        dialog.setPrefWidth(600);
        dialog.setPrefHeight(440);
        StackPane.setAlignment(dialog, Pos.TOP_CENTER);
        StackPane.setMargin(dialog, new Insets(76, 0, 0, 0));

        queryField.textProperty().addListener((_, _, _) -> applyFilter());
        queryField.setOnKeyPressed(e -> {
            int size = filtered.size();
            if (e.getCode() == KeyCode.DOWN && size > 0) {
                int next = (resultList.getSelectionModel().getSelectedIndex() + 1) % size;
                resultList.getSelectionModel().select(next);
                resultList.scrollTo(next);
                e.consume();
            } else if (e.getCode() == KeyCode.UP && size > 0) {
                int prev = (resultList.getSelectionModel().getSelectedIndex() - 1 + size) % size;
                resultList.getSelectionModel().select(prev);
                resultList.scrollTo(prev);
                e.consume();
            } else if (e.getCode() == KeyCode.ENTER) {
                executeSelected();
                e.consume();
            } else if (e.getCode() == KeyCode.ESCAPE) {
                close();
                e.consume();
            }
        });

        resultList.setCellFactory(_ -> new ListCell<>() {
            @Override
            protected void updateItem(PaletteItem item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    setText(null);
                    return;
                }
                Label t = FxKit.label(item.title(), "h2");
                Label sub = FxKit.label(item.group() + "  ·  " + item.subtitle(), "subtitle");
                VBox left = new VBox(2, t, sub);
                HBox.setHgrow(left, Priority.ALWAYS);
                Label badge = FxKit.chip(item.badge(), "accent");
                HBox row = new HBox(8, left, badge);
                row.setAlignment(Pos.CENTER_LEFT);
                row.getStyleClass().add("palette-item");
                setGraphic(row);
            }
        });
        resultList.setOnMouseClicked(e -> {
            if (e.getClickCount() >= 1 && resultList.getSelectionModel().getSelectedItem() != null) {
                executeSelected();
            }
        });
        VBox.setVgrow(resultList, Priority.ALWAYS);

        dialog.getChildren().addAll(queryField, resultList, hintLabel);
        dialog.setOnMouseClicked(javafx.event.Event::consume);

        setOnMouseClicked(_ -> close());
        getChildren().add(dialog);
        setMaxSize(Region.USE_COMPUTED_SIZE, Region.USE_COMPUTED_SIZE);
    }

    public void open(List<PaletteItem> items) {
        this.allItems = List.copyOf(items);
        queryField.setPromptText(I18n.get("palette.placeholder"));
        hintLabel.setText(I18n.get("palette.hint"));
        queryField.clear();
        applyFilter();
        setManaged(true);
        setVisible(true);
        Platform.runLater(queryField::requestFocus);
    }

    public void close() {
        setVisible(false);
        setManaged(false);
    }

    public boolean isOpen() {
        return isVisible();
    }

    private void applyFilter() {
        String q = queryField.getText() == null ? "" : queryField.getText().trim().toLowerCase(Locale.ROOT);
        filtered.clear();
        for (PaletteItem item : allItems) {
            if (q.isEmpty()
                    || item.title().toLowerCase(Locale.ROOT).contains(q)
                    || item.subtitle().toLowerCase(Locale.ROOT).contains(q)
                    || item.group().toLowerCase(Locale.ROOT).contains(q)
                    || item.badge().toLowerCase(Locale.ROOT).contains(q)) {
                filtered.add(item);
            }
        }
        if (!filtered.isEmpty()) {
            resultList.getSelectionModel().selectFirst();
        }
    }

    private void executeSelected() {
        PaletteItem item = resultList.getSelectionModel().getSelectedItem();
        if (item != null) {
            close();
            item.action().run();
        }
    }
}
