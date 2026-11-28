package uz.umd.id.biometric.pad.stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zaxxer.hikari.HikariDataSource;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import uz.umd.id.core.registry.ModuleRegistryService;
import uz.umd.id.entity.EnabledModule;
import uz.umd.id.entity.Organization;
import uz.umd.id.entity.Project;
import uz.umd.id.entity.User;
import uz.umd.id.repository.EnabledModuleRepository;
import uz.umd.id.repository.OrganizationRepository;
import uz.umd.id.repository.ProjectRepository;
import uz.umd.id.repository.UserRepository;
import uz.umd.id.util.JwtUtils;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Increment 8 empirical timeout calibration, failure isolation, adversarial non-lockout,
 * and concurrent 720p burst load/heap profiling suite (Gate 0 DEC-G0-05-CFG & Step 8).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class Stage43TimeoutAndFailureIntegrationTest {

    @LocalServerPort private int serverPort;

    @Autowired private Environment environment;
    @Autowired private Stage43DedicatedDbExecutor dedicatedDb;
    @Autowired private DistributedTenantLeaseService leaseService;
    @Autowired private PassivePadOrchestrator orchestrator;
    @Autowired private JdbcTemplate primaryJdbcTemplate;
    @Autowired private OrganizationRepository organizationRepository;
    @Autowired private ProjectRepository projectRepository;
    @Autowired private EnabledModuleRepository enabledModuleRepository;
    @Autowired private UserRepository userRepository;
    @Autowired private JwtUtils jwtUtils;
    @Autowired private ObjectMapper objectMapper;

    private Organization org;
    private Project project;
    private User user;
    private String jwt;

    @BeforeEach
    void setUp() {
        String tag = UUID.randomUUID().toString().substring(0, 8);
        org = organizationRepository.save(new Organization("Timeout Org " + tag, "to-org-" + tag, "PRO"));
        project = projectRepository.save(new Project(org, "Timeout Proj", "to-proj-" + tag, "DEVELOPMENT"));
        enabledModuleRepository.save(new EnabledModule(project, ModuleRegistryService.MODULE_PAD, "1.0.0", true));
        user = userRepository.save(new User(project, "to-user-" + tag + "@umd.uz", null, "$2a$10$dummyhashvalue1234567890"));
        jwt = jwtUtils.generateAccessToken(user.getId(), user.getEmail());
    }

    @AfterEach
    void tearDown() {
        primaryJdbcTemplate.update("DELETE FROM pad_stream_concurrency_leases WHERE tenant_id = ?", org.getId());
        primaryJdbcTemplate.update("DELETE FROM stream_consumed_evidence WHERE tenant_id = ?", org.getId());
        primaryJdbcTemplate.update("DELETE FROM pad_stream_ceremonies WHERE tenant_id = ?", org.getId());
        primaryJdbcTemplate.update("DELETE FROM auth_challenges WHERE tenant_id = ?", org.getId());
        userRepository.deleteById(user.getId());
        primaryJdbcTemplate.update("DELETE FROM enabled_modules WHERE project_id = ?", project.getId());
        projectRepository.deleteById(project.getId());
        organizationRepository.deleteById(org.getId());
    }

    @Test
    void verifiesApplicationStage43PropertiesDedicatedPoolTimeoutsAndPrimaryPoolIsolation() throws Exception {
        // 1. Verify application-stage43.yml loaded automatically without altering base application.yml
        assertEquals("8000ms", environment.getProperty("server.tomcat.connection-timeout"));
        assertEquals("8388608", environment.getProperty("server.tomcat.max-swallow-size"));
        assertEquals("500", environment.getProperty("stage43.pad.datasource.connection-timeout-ms"));
        assertEquals("500", environment.getProperty("stage43.pad.datasource.statement-timeout-ms"));
        assertEquals("1", environment.getProperty("stage43.pad.datasource.socket-timeout-seconds"));
        assertEquals("1500", environment.getProperty("stage43.pad.stream.eval-deadline-ms"));
        assertEquals("false", environment.getProperty("stage43.pad.stream.allow-stream-format-v1"));

        HikariDataSource stage43Ds = dedicatedDb.getDataSourceForDiagnostics();
        assertEquals(500L, stage43Ds.getConnectionTimeout());
        assertEquals("Stage43HikariPool", stage43Ds.getPoolName());

        // 2. PostgreSQL statement_timeout = 500 ms aborts slow query well before 1,500 ms pg_sleep
        long t0 = System.currentTimeMillis();
        assertThrows(Exception.class, () -> dedicatedDb.executeRequiresNew(status ->
                dedicatedDb.jdbcTemplate().queryForObject(
                        "SELECT pg_sleep(1.5)", new MapSqlParameterSource(), String.class)));
        long elapsedStatementTimeout = System.currentTimeMillis() - t0;
        assertTrue(elapsedStatementTimeout >= 400 && elapsedStatementTimeout < 1400,
                "Expected PostgreSQL statement_timeout ~500 ms, took " + elapsedStatementTimeout + " ms");

        // 3. Saturate all Stage43HikariPool connections -> verify fast fail (503) in ~500 ms
        // AND verify primary Auth/Passkey HikariPool-1 remains completely unaffected (< 100 ms)!
        List<Connection> heldConnections = new ArrayList<>();
        try {
            int maxPool = stage43Ds.getMaximumPoolSize();
            for (int i = 0; i < maxPool; i++) {
                heldConnections.add(stage43Ds.getConnection());
            }

            long acqStart = System.currentTimeMillis();
            assertThrows(ProviderUnavailableException.class,
                    () -> leaseService.acquireLease(org.getId(), "pool-sat-pod"));
            long acqFailMs = System.currentTimeMillis() - acqStart;
            assertTrue(acqFailMs >= 450 && acqFailMs < 2000,
                    "Expected Hikari fast-fail ~500 ms, took " + acqFailMs + " ms");

            // Primary Auth/Passkey database pool stays instant!
            long primaryStart = System.currentTimeMillis();
            Integer alive = primaryJdbcTemplate.queryForObject("SELECT 1", Integer.class);
            long primaryMs = System.currentTimeMillis() - primaryStart;
            assertEquals(1, alive);
            assertTrue(primaryMs < 250, "Primary pool stalled unexpectedly: " + primaryMs + " ms");
        } finally {
            for (Connection c : heldConnections) {
                try {
                    c.close();
                } catch (Exception ignored) {}
            }
        }
    }

    @Test
    void enforcesRealTomcatChunkedOverflow413AndNonLockoutUnderAdversarialAttacks() throws Exception {
        String sessionId = "sess-http-" + UUID.randomUUID();

        // Issue genuine challenge via real Tomcat HTTP port
        HttpURLConnection startConn = (HttpURLConnection) URI.create(
                "http://localhost:" + serverPort + "/api/v1/pad/stream/challenge/start").toURL().openConnection();
        startConn.setRequestMethod("POST");
        startConn.setDoOutput(true);
        startConn.setRequestProperty("Authorization", "Bearer " + jwt);
        startConn.setRequestProperty("X-Project-ID", project.getId().toString());
        startConn.setRequestProperty("Origin", "http://localhost:3000");
        startConn.setRequestProperty("Content-Type", "application/json");
        try (OutputStream os = startConn.getOutputStream()) {
            os.write(("{\"sessionId\":\"" + sessionId + "\",\"consentGranted\":true}").getBytes(StandardCharsets.UTF_8));
        }
        assertEquals(200, startConn.getResponseCode());
        JsonNode startJson;
        try (InputStream is = startConn.getInputStream()) {
            startJson = objectMapper.readTree(is).get("data");
        }
        String challengeRef = startJson.get("challengeReference").asText();
        String ceremonyId = startJson.get("ceremonyId").asText();

        // Build valid 1.51 MB COM-padded SOF0 frame -> 6 frames = ~9.09 MB streamed chunked (NO Content-Length) -> strict HTTP 413!
        byte[] baseJpeg = PureJavaSof0JpegDecoderTest.TestBaselineJpegEncoder.encodeColorSof0(
                PureJavaSof0JpegDecoderTest.generateColorGradientRgb(240, 240), 240, 240, true, 0, 1);
        byte[] paddedValidJpeg = padJpegWithCom(baseJpeg, 25, 60_000);

        HttpURLConnection evalConn = (HttpURLConnection) URI.create(
                "http://localhost:" + serverPort + "/api/v1/pad/stream/evaluate").toURL().openConnection();
        evalConn.setRequestMethod("POST");
        evalConn.setDoOutput(true);
        evalConn.setChunkedStreamingMode(65536);
        evalConn.setRequestProperty("Authorization", "Bearer " + jwt);
        evalConn.setRequestProperty("X-Project-ID", project.getId().toString());
        evalConn.setRequestProperty("Origin", "http://localhost:3000");
        evalConn.setRequestProperty("Content-Type", PadStreamController.CONTENT_TYPE_STREAM_BURST_V1);
        evalConn.setRequestProperty("X-UMD-Challenge-Reference", challengeRef);
        evalConn.setRequestProperty("X-UMD-Ceremony-Id", ceremonyId);
        evalConn.setRequestProperty("X-UMD-Session-Id", sessionId);
        evalConn.setRequestProperty("X-UMD-Consent-Granted", "true");
        evalConn.setRequestProperty("X-UMD-Consent-Policy-Version", "v1.0");

        try (OutputStream os = evalConn.getOutputStream()) {
            DataOutputStream dos = new DataOutputStream(os);
            dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
            dos.writeInt(1); // formatVersion
            dos.writeInt(6); // 6 frames * ~1.51 MB > 8 MiB
            try {
                for (int i = 0; i < 6; i++) {
                    dos.writeInt(i);
                    dos.writeLong(1000L + i * 66L);
                    dos.writeInt(240);
                    dos.writeInt(240);
                    dos.writeInt(paddedValidJpeg.length);
                    dos.write(paddedValidJpeg);
                }
                dos.flush();
            } catch (IOException expectedResetOnEarly413Abort) {
                // Server may close socket immediately upon crossing 8,388,608 bytes
            }
        }
        assertEquals(413, evalConn.getResponseCode(),
                "Live Tomcat must abort chunked >8 MiB stream with HTTP 413 PAYLOAD_TOO_LARGE");

        // Adversarial repeated bad/forged requests (6 consecutive failures > lockout threshold 5):
        // Verify victim user account is NEVER locked out (FIDO2 passkey path unaffected)
        for (int i = 0; i < 6; i++) {
            HttpURLConnection badConn = (HttpURLConnection) URI.create(
                    "http://localhost:" + serverPort + "/api/v1/pad/stream/evaluate").toURL().openConnection();
            badConn.setRequestMethod("POST");
            badConn.setDoOutput(true);
            badConn.setRequestProperty("Authorization", "Bearer " + jwt);
            badConn.setRequestProperty("X-Project-ID", project.getId().toString());
            badConn.setRequestProperty("Content-Type", PadStreamController.CONTENT_TYPE_STREAM_BURST_V1);
            badConn.setRequestProperty("X-UMD-Challenge-Reference", challengeRef + "TAMPERED");
            badConn.setRequestProperty("X-UMD-Ceremony-Id", ceremonyId);
            badConn.setRequestProperty("X-UMD-Session-Id", sessionId);
            badConn.setRequestProperty("X-UMD-Consent-Granted", "true");
            badConn.setRequestProperty("X-UMD-Consent-Policy-Version", "v1.0");
            try (OutputStream os = badConn.getOutputStream()) {
                os.write("BAD".getBytes(StandardCharsets.US_ASCII));
            }
            assertEquals(401, badConn.getResponseCode());
        }

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertEquals(0, reloaded.getFailedLoginAttempts());
        assertNull(reloaded.getLockedUntil());
        assertEquals("ACTIVE", reloaded.getStatus());
    }

    @Test
    void measuresEmpiricalConcurrent720pBurstLatencyAndHeapDeltaConservatively() throws Exception {
        // Empirical profiling of 4 concurrent 1280x720 (720p) x 6-frame baseline SOF0 bursts
        int w = 1280;
        int h = 720;
        byte[] hdBurst = build720pBurst(w, h, 6);

        System.gc();
        long heapBeforeBytes = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
        long wallStartNs = System.nanoTime();

        ExecutorService drivers = Executors.newFixedThreadPool(4);
        try {
            List<Callable<PassivePadOrchestrator.OrchestratedResult>> tasks = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                tasks.add(() -> {
                    UUID cId = UUID.randomUUID();
                    return orchestrator.evaluateStreamingBurst(
                            org.getId(), project.getId(), user.getId(), cId,
                            "prof-" + cId, "ref-" + cId,
                            Stage43PadChallengeAdapter.sha256Hex("ref-" + cId),
                            new java.io.ByteArrayInputStream(hdBurst),
                            8_388_608L, 100L, java.time.Instant.now(), 8_000L, 1_500L);
                });
            }
            List<Future<PassivePadOrchestrator.OrchestratedResult>> results = drivers.invokeAll(tasks, 15, TimeUnit.SECONDS);
            for (Future<PassivePadOrchestrator.OrchestratedResult> f : results) {
                PassivePadOrchestrator.OrchestratedResult r = f.get();
                assertEquals(6, r.streamVerification().frameCount());
                assertNull(r.passiveAssessment().calibratedProbability());
            }
        } finally {
            drivers.shutdownNow();
        }

        long wallElapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - wallStartNs);
        long heapAfterBytes = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
        System.out.printf(
                "[STAGE43-EMPIRICAL-PROFILE] 4 concurrent 1280x720x6 bursts: wallMs=%d ms, burstSize=%d B, heapBefore=%.2f MB, heapAfter=%.2f MB%n",
                wallElapsedMs, hdBurst.length, heapBeforeBytes / (1024.0 * 1024.0), heapAfterBytes / (1024.0 * 1024.0));
        assertTrue(wallElapsedMs < 5_000L, "4 concurrent 720p bursts exceeded conservative 5s bound: " + wallElapsedMs + " ms");
    }

    private static byte[] build720pBurst(int w, int h, int count) throws IOException {
        byte[] baseRgb = new byte[w * h * 3];
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int off = (y * w + x) * 3;
                baseRgb[off] = (byte) ((x * 200) / w + 20);
                baseRgb[off + 1] = (byte) ((y * 180) / h + 20);
                baseRgb[off + 2] = (byte) (((x + y) * 120) / (w + h) + 30);
            }
        }
        byte[] jpeg = PureJavaSof0JpegDecoderTest.TestBaselineJpegEncoder.encodeColorSof0(baseRgb, w, h, true, 0, 1);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.write("UMD-STREAM-BURST-V1".getBytes(StandardCharsets.US_ASCII));
        dos.writeInt(1);
        dos.writeInt(count);
        for (int i = 0; i < count; i++) {
            dos.writeInt(i);
            dos.writeLong(1000L + i * 66L);
            dos.writeInt(w);
            dos.writeInt(h);
            dos.writeInt(jpeg.length);
            dos.write(jpeg);
        }
        dos.flush();
        return baos.toByteArray();
    }

    private static byte[] padJpegWithCom(byte[] jpeg, int comCount, int payloadBytes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(jpeg.length + comCount * (payloadBytes + 4));
        out.write(jpeg, 0, 2);
        int segLen = payloadBytes + 2;
        byte[] pad = new byte[payloadBytes];
        for (int i = 0; i < comCount; i++) {
            out.write(0xFF);
            out.write(0xFE);
            out.write((segLen >>> 8) & 0xFF);
            out.write(segLen & 0xFF);
            out.write(pad, 0, pad.length);
        }
        out.write(jpeg, 2, jpeg.length - 2);
        return out.toByteArray();
    }
}
