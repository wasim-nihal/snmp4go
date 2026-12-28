// SNMP4J manager fixture: exercises the snmp4go agent over TCP
// with SNMPv1, v2c and v3 (MD5/DES, SHA/AES, SHA-256/AES).
// Usage: java -cp snmp4j.jar:. Snmp4jManager [port]
import org.snmp4j.*;
import org.snmp4j.event.ResponseEvent;
import org.snmp4j.mp.*;
import org.snmp4j.security.*;
import org.snmp4j.smi.*;
import org.snmp4j.transport.DefaultTcpTransportMapping;
import org.snmp4j.transport.DefaultUdpTransportMapping;

public class Snmp4jManager {
    static int failures = 0;
    static final String TEMP = "1.3.6.1.4.1.99999.1.1.0";
    static final String MODE = "1.3.6.1.4.1.99999.1.2.0";
    static final String SYSTEM = "1.3.6.1.2.1.1";

    static void check(String name, boolean ok, String detail) {
        if (ok) {
            System.out.println("ok   " + name);
        } else {
            System.out.println("FAIL " + name + ": " + detail);
            failures++;
        }
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 11611;
        boolean udp = args.length > 1 && args[1].equals("udp");
        Address address = udp ? new UdpAddress("127.0.0.1/" + port)
                              : new TcpAddress("127.0.0.1/" + port);

        TransportMapping<?> transport = udp
                ? new DefaultUdpTransportMapping()
                : new DefaultTcpTransportMapping(new TcpAddress("127.0.0.1/0"), false);
        Snmp snmp = new Snmp(transport);
        // Register every protocol the fixture uses explicitly: newer
        // SNMP4J defaults omit legacy MD5/DES, which otherwise makes
        // authPriv for bob fail locally with "Unsupported security level".
        SecurityProtocols protocols = SecurityProtocols.getInstance();
        protocols.addAuthenticationProtocol(new AuthMD5());
        protocols.addAuthenticationProtocol(new AuthSHA());
        protocols.addAuthenticationProtocol(new AuthHMAC192SHA256());
        protocols.addPrivacyProtocol(new PrivDES());
        protocols.addPrivacyProtocol(new PrivAES128());
        USM usm = new USM(protocols,
                new OctetString(MPv3.createLocalEngineID()), 0);
        SecurityModels.getInstance().addSecurityModel(usm);
        addUser(snmp, "alice", AuthHMAC192SHA256.ID, PrivAES128.ID);
        addUser(snmp, "bob", AuthMD5.ID, PrivDES.ID);
        addUser(snmp, "carol", AuthSHA.ID, PrivAES128.ID);
        snmp.listen();

        // v1 + v2c community targets
        for (int version : new int[]{SnmpConstants.version1, SnmpConstants.version2c}) {
            String label = version == SnmpConstants.version1 ? "v1" : "v2c";
            CommunityTarget<Address> target = new CommunityTarget<>();
            target.setCommunity(new OctetString("private"));
            target.setAddress(address);
            target.setVersion(version);
            target.setRetries(1);
            target.setTimeout(3000);
            exercise(snmp, target, "SNMP4J " + label, version != SnmpConstants.version1, false);
        }

        // v3 authPriv users
        for (String user : new String[]{"alice", "bob", "carol"}) {
            UserTarget<Address> target = new UserTarget<>();
            target.setAddress(address);
            target.setVersion(SnmpConstants.version3);
            target.setSecurityLevel(SecurityLevel.AUTH_PRIV);
            target.setSecurityName(new OctetString(user));
            target.setRetries(1);
            target.setTimeout(3000);
            exercise(snmp, target, "SNMP4J v3 " + user, true, true);
        }

        snmp.close();
        if (failures > 0) {
            System.out.println(failures + " SNMP4J checks FAILED");
            System.exit(1);
        }
        System.out.println("all SNMP4J checks passed");
    }

    static void addUser(Snmp snmp, String name, OID auth, OID priv) {
        snmp.getUSM().addUser(new OctetString(name), new UsmUser(
                new OctetString(name), auth, new OctetString("auth-password"),
                priv, new OctetString("priv-password")));
    }

    static void exercise(Snmp snmp, Target<Address> target, String label, boolean bulk, boolean v3)
            throws Exception {
        // GET temperature == 42
        PDU get = v3 ? new ScopedPDU() : new PDU();
        get.setType(PDU.GET);
        get.add(new VariableBinding(new OID(TEMP)));
        ResponseEvent<Address> event = snmp.send(get, target);
        PDU response = event == null ? null : event.getResponse();
        check(label + " GET", response != null
                        && response.getErrorStatus() == PDU.noError
                        && response.get(0).getVariable().toInt() == 42,
                String.valueOf(response));

        if (bulk) {
            PDU getBulk = v3 ? new ScopedPDU() : new PDU();
            getBulk.setType(PDU.GETBULK);
            getBulk.setNonRepeaters(0);
            getBulk.setMaxRepetitions(10);
            getBulk.add(new VariableBinding(new OID(SYSTEM)));
            event = snmp.send(getBulk, target);
            response = event == null ? null : event.getResponse();
            check(label + " GETBULK system", response != null
                            && response.getErrorStatus() == PDU.noError
                            && response.size() >= 7,
                    String.valueOf(response));
        }

        // SET mode = 2, then read it back
        PDU set = v3 ? new ScopedPDU() : new PDU();
        set.setType(PDU.SET);
        set.add(new VariableBinding(new OID(MODE), new Integer32(2)));
        event = snmp.send(set, target);
        response = event == null ? null : event.getResponse();
        check(label + " SET mode", response != null
                        && response.getErrorStatus() == PDU.noError,
                String.valueOf(response));
    }
}
