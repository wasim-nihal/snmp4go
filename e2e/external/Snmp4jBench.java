// SNMP4J manager benchmark: same measurements as e2e/interop/bench
// (snmp4go vs gosnmp), against the snmp4go agent fixture.
// Usage: java -cp snmp4j.jar:. Snmp4jBench [port] [tcp|udp]
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.snmp4j.*;
import org.snmp4j.event.ResponseEvent;
import org.snmp4j.mp.*;
import org.snmp4j.security.*;
import org.snmp4j.smi.*;
import org.snmp4j.transport.DefaultTcpTransportMapping;
import org.snmp4j.transport.DefaultUdpTransportMapping;

public class Snmp4jBench {
    static final String TEMP = "1.3.6.1.4.1.99999.1.1.0";
    static final String TABLE = "1.3.6.1.4.1.99999.2";
    static final long WARMUP_MS = 1000;
    static final long MEASURE_MS = 3000;
    static int port;
    static boolean udp;

    interface Op { boolean run() throws Exception; }

    public static void main(String[] args) throws Exception {
        port = args.length > 0 ? Integer.parseInt(args[0]) : 11611;
        udp = args.length > 1 && args[1].equals("udp");
        System.out.printf("SNMP4J manager vs snmp4go agent at 127.0.0.1:%d (%s), %ds per measurement%n%n",
                port, udp ? "udp" : "tcp", MEASURE_MS / 1000);

        Snmp snmp = newSnmp();
        measure("SNMP4J manager v2c GET", 1, () -> get(snmp, communityTarget(), false));
        measure("SNMP4J manager v3 authPriv GET", 1, () -> get(snmp, userTarget(), true));
        measure("SNMP4J manager BulkWalk 500-row table", 1, () -> bulkWalk(snmp));
        snmp.close();

        int workers = 16;
        Snmp[] clients = new Snmp[workers];
        for (int i = 0; i < workers; i++) clients[i] = newSnmp();
        AtomicInteger next = new AtomicInteger();
        measure("SNMP4J manager v2c GET (parallel)", workers,
                () -> get(clients[next.getAndIncrement() % workers], communityTarget(), false));
        for (Snmp c : clients) c.close();
    }

    static Snmp newSnmp() throws Exception {
        TransportMapping<?> transport = udp
                ? new DefaultUdpTransportMapping()
                : new DefaultTcpTransportMapping(new TcpAddress("127.0.0.1/0"), false);
        Snmp snmp = new Snmp(transport);
        USM usm = new USM(SecurityProtocols.getInstance(),
                new OctetString(MPv3.createLocalEngineID()), 0);
        SecurityModels.getInstance().addSecurityModel(usm);
        snmp.getUSM().addUser(new OctetString("alice"), new UsmUser(
                new OctetString("alice"), AuthHMAC192SHA256.ID,
                new OctetString("auth-password"), PrivAES128.ID,
                new OctetString("priv-password")));
        snmp.listen();
        return snmp;
    }

    static Address address() {
        return udp ? new UdpAddress("127.0.0.1/" + port)
                   : new TcpAddress("127.0.0.1/" + port);
    }

    static CommunityTarget<Address> communityTarget() {
        CommunityTarget<Address> target = new CommunityTarget<>();
        target.setCommunity(new OctetString("public"));
        target.setAddress(address());
        target.setVersion(SnmpConstants.version2c);
        target.setRetries(0);
        target.setTimeout(5000);
        return target;
    }

    static UserTarget<Address> userTarget() {
        UserTarget<Address> target = new UserTarget<>();
        target.setAddress(address());
        target.setVersion(SnmpConstants.version3);
        target.setSecurityLevel(SecurityLevel.AUTH_PRIV);
        target.setSecurityName(new OctetString("alice"));
        target.setRetries(0);
        target.setTimeout(5000);
        return target;
    }

    static boolean get(Snmp snmp, Target<Address> target, boolean v3) throws Exception {
        PDU pdu = v3 ? new ScopedPDU() : new PDU();
        pdu.setType(PDU.GET);
        pdu.add(new VariableBinding(new OID(TEMP)));
        ResponseEvent<Address> event = snmp.send(pdu, target);
        PDU response = event == null ? null : event.getResponse();
        return response != null && response.getErrorStatus() == PDU.noError
                && response.get(0).getVariable().toInt() == 42;
    }

    static boolean bulkWalk(Snmp snmp) throws Exception {
        OID root = new OID(TABLE);
        OID cursor = root;
        int count = 0;
        while (true) {
            PDU pdu = new PDU();
            pdu.setType(PDU.GETBULK);
            pdu.setNonRepeaters(0);
            pdu.setMaxRepetitions(50);
            pdu.add(new VariableBinding(cursor));
            ResponseEvent<Address> event = snmp.send(pdu, communityTarget());
            PDU response = event == null ? null : event.getResponse();
            if (response == null || response.getErrorStatus() != PDU.noError) return false;
            boolean done = true;
            for (VariableBinding vb : response.getVariableBindings()) {
                if (!vb.getOid().startsWith(root)
                        || vb.getVariable().getSyntax() == SMIConstants.EXCEPTION_END_OF_MIB_VIEW) {
                    continue;
                }
                cursor = vb.getOid();
                count++;
                done = false;
            }
            if (done) break;
        }
        return count == 1500;
    }

    static void measure(String name, int workers, Op op) throws Exception {
        // Warmup (JIT, connection, engine discovery), then measure.
        long warmupEnd = System.currentTimeMillis() + WARMUP_MS;
        while (System.currentTimeMillis() < warmupEnd) {
            if (!op.run()) throw new IllegalStateException(name + " failed in warmup");
        }
        AtomicLong ops = new AtomicLong();
        AtomicLong errors = new AtomicLong();
        long deadline = System.currentTimeMillis() + MEASURE_MS;
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CountDownLatch done = new CountDownLatch(workers);
        for (int i = 0; i < workers; i++) {
            pool.submit(() -> {
                while (System.currentTimeMillis() < deadline) {
                    try {
                        if (op.run()) ops.incrementAndGet();
                        else errors.incrementAndGet();
                    } catch (Exception e) {
                        errors.incrementAndGet();
                    }
                }
                done.countDown();
            });
        }
        done.await();
        pool.shutdown();
        System.out.printf("%-46s workers=%-3d %8.0f ops/s  (%d errors)%n",
                name, workers, ops.get() * 1000.0 / MEASURE_MS, errors.get());
    }
}
