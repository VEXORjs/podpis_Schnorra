package cryptoSchnorr;

import javafx.concurrent.Task;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import java.math.BigInteger;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class Controller {
    private static final Logger logger = LogManager.getLogger(Controller.class);

    // Pola FX wejściowe/wyjściowe
    @FXML private TextField p, q, r, s;
    @FXML private TextArea up, y, g, statusLabel;
    @FXML private PasswordField x;

    private final CheckSign sign = new CheckSign();

    @FXML
    private void setupSchnorr() {

        if (p.getText().isBlank() || q.getText().isBlank()) {
            statusLabel.setText("Błąd: Uzupełnij pola p i q!");
            return;
        }

        try {
            final BigInteger pval = new BigInteger(p.getText().trim());
            final BigInteger qval = new BigInteger(q.getText().trim());

            // 3. Tworzymy zadanie w tle
            Task<GeneratorSignature> task = new Task<>() {
                @Override
                protected GeneratorSignature call() throws Exception {
                    return new GeneratorSignature(pval, qval);
                }
            };

            task.setOnSucceeded(event -> {
                GeneratorSignature result = task.getValue();
                y.setText(result.getY().toString());
                g.setText(result.getG().toString());
                x.setText(result.getX().toString());
                statusLabel.setText("Parametry wygenerowane pomyślnie!");
                event.consume();
            });

            task.setOnFailed(event -> {
                statusLabel.setText("Błąd podczas obliczeń w tle!");
                event.consume();
                logger.error(event.getSource().getException());
            });

            new Thread(task).start();

        } catch (NumberFormatException e) {
            statusLabel.setText("Błąd: Wprowadź poprawne liczby!");
            logger.error(e.getMessage());
        }
    }

    @FXML
    private void handleSign() {

        if (up.getText().isEmpty() || p.getText().isEmpty() || q.getText().isEmpty() || x.getText().isEmpty()) {
            statusLabel.setText("Nie podano wymaganych parametrów do podpisu!");
            statusLabel.setStyle("-fx-text-fill: red");
            return;
        }

        try {
            String data = up.getText();
            BigInteger pVal = new BigInteger(p.getText().trim());
            BigInteger qVal = new BigInteger(q.getText().trim());
            BigInteger xVal = new BigInteger(x.getText().trim());

            // Tworzymy generator i podpisujemy
            GeneratorSignature gen = new GeneratorSignature(pVal, qVal, xVal);
            BigInteger[] signature = gen.sign(data);

            // Wyświetlamy r i s
            r.setText(signature[0].toString());
            s.setText(signature[1].toString());

            // Czyścimy pole typu password
            x.setText("");

            statusLabel.setText("Wiadomość podpisana pomyślnie!");
            statusLabel.setStyle("-fx-text-fill: green");
        } catch (Exception e) {
            statusLabel.setText("Błąd podczas podpisywania!");
            statusLabel.setStyle("-fx-text-fill: red");
            logger.error(e.getMessage());
        }
    }

    @FXML
    private void handleVerify() {

        if (p.getText().isEmpty() || q.getText().isEmpty() || up.getText().isEmpty() ||
                r.getText().isEmpty() || s.getText().isEmpty() || g.getText().isEmpty() || y.getText().isEmpty()) {
            statusLabel.setText("Błąd: Brak danych do weryfikacji!");
            statusLabel.setStyle("-fx-text-fill: red");
            return;
        }

        try {
            BigInteger pVal = new BigInteger(p.getText().trim());
            BigInteger qVal = new BigInteger(q.getText().trim());
            BigInteger gVal = new BigInteger(g.getText().trim());
            BigInteger yVal = new BigInteger(y.getText().trim());

            BigInteger rVal = new BigInteger(r.getText().trim());
            BigInteger sVal = new BigInteger(s.getText().trim());
            BigInteger[] tab = {rVal, sVal};

            String data = up.getText();

            // Weryfikacja
            boolean isValid = sign.verify(pVal, qVal, gVal, yVal, tab, data);

            if (isValid) {
                statusLabel.setText("Podpis poprawny!");
                statusLabel.setStyle("-fx-text-fill: green");
            } else {
                statusLabel.setText("Podpis NIEPOPRAWNY!");
                statusLabel.setStyle("-fx-text-fill: red");
            }
        } catch (Exception e) {
            statusLabel.setText("Błąd: Niepoprawny format danych!");
            statusLabel.setStyle("-fx-text-fill: orange");
            logger.error(e.getMessage());
        }
    }
}