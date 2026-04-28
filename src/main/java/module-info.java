module SchnorrSignature {
    requires javafx.controls;
    requires javafx.fxml;
    requires org.apache.logging.log4j;
    requires java.desktop;

    opens cryptoSchnorr to javafx.fxml;
    exports cryptoSchnorr;
}