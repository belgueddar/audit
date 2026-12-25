package ma.ormvaa.cyberaudit.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class ThreatHeuristicsServiceTest {

    @Test
    void secretAndLuhnScannerDetectsTokensAndValidCardsWithoutEchoingRawSecrets() {
        String aws = "AKIAIOSFODNN7EXAMPLE";
        // Standard Luhn test number 4532 0151 1283 0366
        String card = "4532 0151 1283 0366";
        String text = "export AWS_KEY=" + aws + "\nCard: " + card + "\nLink: https://bit.ly/3abcDef";

        ThreatHeuristicsService.TextThreatScan res = ThreatHeuristicsService.scanText(text);
        assertTrue(res.hasSecretsOrCards());
        assertTrue(res.hasShortLink());
        String joined = String.join("|", res.findings());
        assertTrue(joined.contains("AWS_ACCESS_KEY_ID"));
        assertTrue(joined.contains("PAYMENT_CARD_LUHN_VALID"));
        assertTrue(joined.contains("SHORTENED_URL_IN_CLIPBOARD"));
        assertFalse(joined.contains(aws), "Scanner output must never echo raw key");
        assertFalse(joined.contains("4532"), "Scanner output must never echo raw card digits");

        assertFalse(ThreatHeuristicsService.isValidLuhn("4532015112830367"));
        assertFalse(ThreatHeuristicsService.isValidLuhn("0000000000000000"));
    }

    @Test
    void fileMagicInspectorFlagsExeDisguisedAsPdfDoubleExtensionsAndVerifiesRealPdf(@TempDir Path dir) throws Exception {
        // 1. Windows PE executable ("MZ...") disguised as Invoice.pdf
        Path fakePdf = dir.resolve("Invoice_Urgent.pdf");
        Files.write(fakePdf, new byte[]{0x4D, 0x5A, (byte) 0x90, 0x00, 0x03, 0x00, 0x00, 0x00});
        var fakeRes = ThreatHeuristicsService.inspectFile(fakePdf);
        assertTrue(fakeRes.spoofDetected());
        assertEquals("WINDOWS_PE_EXECUTABLE", fakeRes.detectedFormat());
        assertNull(fakeRes.supportedAiMimeType());

        // 2. Double extension Invoice.pdf.exe
        Path doubleExt = dir.resolve("Statement.pdf.exe");
        Files.write(doubleExt, new byte[]{0x4D, 0x5A, 0x00, 0x00});
        var dblRes = ThreatHeuristicsService.inspectFile(doubleExt);
        assertTrue(dblRes.spoofDetected());
        assertTrue(String.join(",", dblRes.warnings()).contains("DECEPTIVE_DOUBLE_EXTENSION"));

        // 3. Genuine PDF header ("%PDF-1.7")
        Path realPdf = dir.resolve("Audit_Policy.pdf");
        Files.writeString(realPdf, "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");
        var pdfRes = ThreatHeuristicsService.inspectFile(realPdf);
        assertFalse(pdfRes.spoofDetected());
        assertEquals("PDF_DOCUMENT", pdfRes.detectedFormat());
        assertEquals("application/pdf", pdfRes.supportedAiMimeType());
        assertEquals(64, pdfRes.sha256().length());
    }

    @Test
    void differenceHashDistinguishesStaticVersusChangedFrames() {
        BufferedImage imgA = new BufferedImage(320, 180, BufferedImage.TYPE_INT_RGB);
        Graphics2D gA = imgA.createGraphics();
        gA.setColor(Color.DARK_GRAY);
        gA.fillRect(0, 0, 320, 180);
        gA.setColor(Color.WHITE);
        gA.fillRect(20, 20, 120, 140);
        gA.dispose();

        // Identical layout -> distance 0
        long hashA1 = ThreatHeuristicsService.computeDifferenceHash64(imgA);
        long hashA2 = ThreatHeuristicsService.computeDifferenceHash64(imgA);
        assertEquals(0, ThreatHeuristicsService.hammingDistance(hashA1, hashA2));

        // Inverted layout -> large Hamming distance
        BufferedImage imgB = new BufferedImage(320, 180, BufferedImage.TYPE_INT_RGB);
        Graphics2D gB = imgB.createGraphics();
        gB.setColor(Color.WHITE);
        gB.fillRect(0, 0, 320, 180);
        gB.setColor(Color.BLACK);
        gB.fillRect(180, 10, 130, 150);
        gB.dispose();

        long hashB = ThreatHeuristicsService.computeDifferenceHash64(imgB);
        assertTrue(ThreatHeuristicsService.hammingDistance(hashA1, hashB) > 8);
    }
}
