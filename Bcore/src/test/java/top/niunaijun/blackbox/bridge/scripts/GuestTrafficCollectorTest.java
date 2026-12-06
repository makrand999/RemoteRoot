package top.niunaijun.blackbox.bridge.scripts;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class GuestTrafficCollectorTest {

    @Before
    public void setUp() {
        GuestTrafficCollector.clear();
    }

    @Test
    public void emitsAndReadsKeylogCustomKeysCertsAndPackets() throws Exception {
        assertTrue(GuestTrafficCollector.emitKeylog(
                "CLIENT_TRAFFIC_SECRET_0 aabbccdd00112233 0123456789abcdef"));
        // Duplicate keylog line should be deduplicated
        assertTrue(GuestTrafficCollector.emitKeylog(
                "CLIENT_TRAFFIC_SECRET_0 aabbccdd00112233 0123456789abcdef"));

        assertTrue(GuestTrafficCollector.emitKey(new JSONObject()
                .put("label", "game_session")
                .put("cipher", "aes-256-gcm")
                .put("key_hex", "00112233445566778899aabbccddeeff")
                .put("iv_hex", "aabbccddeeff")
                .put("peer", "203.0.113.10:39698")));

        assertTrue(GuestTrafficCollector.emitCert(new JSONObject()
                .put("peer", "203.0.113.10:443")
                .put("host", "login.example.com")
                .put("subject", "CN=login.example.com")
                .put("issuer", "CN=Example CA")
                .put("sha256", "deadbeef")));

        assertTrue(GuestTrafficCollector.emitPacket(new JSONObject()
                .put("direction", "out")
                .put("protocol", "game_udp")
                .put("peer", "203.0.113.10:39698")
                .put("payload_utf8", "HELLO_WORLD")));

        JSONObject snap = GuestTrafficCollector.read(new JSONObject()
                .put("limit", 50)
                .put("include_keylog", true)
                .put("include_certs", true));

        JSONArray keylog = snap.getJSONArray("keylog_lines");
        assertEquals(1, keylog.length());
        assertTrue(snap.getString("keylog_text").contains("CLIENT_TRAFFIC_SECRET_0"));

        JSONArray keys = snap.getJSONArray("custom_keys");
        assertEquals(1, keys.length());
        assertEquals("aes-256-gcm", keys.getJSONObject(0).getString("cipher"));

        JSONArray certs = snap.getJSONArray("certs");
        assertEquals(1, certs.length());
        assertEquals("login.example.com", certs.getJSONObject(0).getString("host"));

        JSONArray pkts = snap.getJSONArray("script_events");
        assertEquals(1, pkts.length());
        assertEquals("HELLO_WORLD", pkts.getJSONObject(0).getString("preview"));
        assertEquals(11, pkts.getJSONObject(0).getInt("bytes"));

        // Protocol filter should exclude non-matching packets
        JSONObject filtered = GuestTrafficCollector.read(new JSONObject()
                .put("protocol", "http")
                .put("clear", true));
        assertEquals(0, filtered.getJSONArray("script_events").length());

        // Clear should have emptied buffers
        JSONObject afterClear = GuestTrafficCollector.read(new JSONObject());
        assertEquals(0, afterClear.getJSONArray("script_events").length());
        assertEquals(0, afterClear.getJSONArray("keylog_lines").length());
    }

    @Test
    public void decodesProcNetIpv4AndIpv6Lines() {
        // 0100007F:1F90 -> 127.0.0.1:8080, 0A7100CB:01BB -> 203.0.113.10:443
        String tcpLine = "   0: 0100007F:1F90 0A7100CB:01BB 01 00000000:00000000 00:00000000 00000000 10234 0 12345 1 0 20 4 0 10 -1";
        JSONObject parsed = GuestTrafficCollector.parseProcNetLine("tcp", tcpLine, 10234);
        assertNotNull(parsed);
        assertEquals("tcp", parsed.optString("protocol"));
        assertEquals("127.0.0.1:8080", parsed.optString("local"));
        assertEquals("203.0.113.10:443", parsed.optString("peer"));
        assertEquals(10234, parsed.optInt("uid"));

        // Mismatched UID is filtered out
        assertNull(GuestTrafficCollector.parseProcNetLine("tcp", tcpLine, 99999));

        // Unconnected peer (port 0) is filtered out
        String listenLine = "   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10234 0 12346 1 0 20 4 0 10 -1";
        assertNull(GuestTrafficCollector.parseProcNetLine("tcp", listenLine, 10234));
    }

    @Test
    public void scriptVmExposesTrafficNamespace() throws Exception {
        String js = ""
                + "traffic.emitKeylog('CLIENT_RANDOM 112233 445566');\n"
                + "traffic.emitKey({ label: 'k1', cipher: 'chacha20', key_hex: 'abcd', peer: '1.2.3.4:9000' });\n"
                + "traffic.emitPacket({ dir: 'in', protocol: 'custom_bin', peer: '1.2.3.4:9000', payload_hex: '486921' });\n"
                + "let snap = traffic.read(10, false);\n"
                + "log('pkts=' + snap.script_events.length + ' kl=' + snap.keylog_lines.length);\n";

        JSONObject res = GuestMiniScriptVm.execute("test-traffic", js, new JSONObject(), true);
        assertTrue(res.optBoolean("ok", false));
        JSONArray logs = res.getJSONArray("logs");
        assertEquals("pkts=1 kl=1", logs.getString(0));

        JSONObject snap = GuestTrafficCollector.read(new JSONObject());
        assertEquals("Hi!", snap.getJSONArray("script_events").getJSONObject(0).getString("preview"));
    }

    @Test
    public void parsesHttpMetadataCorrelatesDnsBuildsHarAndValidatesPreset() throws Exception {
        GuestTrafficCollector.recordDnsResolution("api.example.com", java.util.Collections.singletonList("203.0.113.50"));
        assertEquals("api.example.com", GuestTrafficCollector.resolveHostForPeer("203.0.113.50:443"));

        String rawHttp = "POST /v1/auth HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";
        assertTrue(GuestTrafficCollector.emitPacket(new JSONObject()
                .put("dir", "write")
                .put("protocol", "tls")
                .put("peer", "203.0.113.50:443")
                .put("payload_utf8", rawHttp)));

        JSONObject snap = GuestTrafficCollector.read(new JSONObject().put("limit", 10).put("clear", true));
        JSONArray pkts = snap.getJSONArray("script_events");
        assertEquals(2, pkts.length()); // dns + tls http post
        JSONObject httpPkt = pkts.getJSONObject(1);
        assertEquals("POST", httpPkt.optString("http_method"));
        assertEquals("/v1/auth", httpPkt.optString("http_path"));
        assertEquals("api.example.com", httpPkt.optString("host"));
        assertEquals("application/json", httpPkt.optString("content_type"));

        JSONObject har = GuestTrafficCollector.buildHarJson("Test", pkts);
        JSONArray entries = har.getJSONObject("log").getJSONArray("entries");
        assertEquals(1, entries.length()); // DNS filtered out, HTTP/TLS kept
        assertEquals("POST", entries.getJSONObject(0).getJSONObject("request").getString("method"));
        assertEquals("https://api.example.com/v1/auth", entries.getJSONObject(0).getJSONObject("request").getString("url"));

        // Verify BOM stripping in GuestMiniScriptVm
        JSONObject bomRes = GuestMiniScriptVm.execute("bom-test", "\uFEFFlet x = 7; return x * 6;", new JSONObject(), false);
        assertTrue(bomRes.getBoolean("ok"));
        assertEquals(42L, bomRes.getLong("result"));

        // Verify NetworkInspectorPluginPreset passes BridgeScriptStore validation cleanly
        JSONObject presetSpec = NetworkInspectorPluginPreset.buildSpec(
                NetworkInspectorPluginPreset.PRESET_NETWORK_INSPECTOR, "org.example.aurixdiag");
        JSONObject validated = BridgeScriptStore.validateScriptSpec(presetSpec);
        assertTrue(validated.getJSONArray("capabilities").toString().contains("panel"));
        assertEquals(4, validated.getJSONObject("panel").getJSONArray("actions").length());
    }
}
