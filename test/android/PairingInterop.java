package com.dropsync.app;

import java.util.HexFormat;

/** Prints what the production Android key exchange derives, for comparison with Node. */
public final class PairingInterop {
    private static final HexFormat HEX = HexFormat.of();

    public static void main(String[] args) throws Exception {
        if (args[0].equals("vector")) {
            byte[] point = PairingExchange.generator(args[1].getBytes("UTF-8"), HEX.parseHex(args[2]), HEX.parseHex(args[3]));
            System.out.println(HEX.formatHex(point) + " " + HEX.formatHex(PairingExchange.multiply(HEX.parseHex(args[4]), point)));
            return;
        }
        // role code requestId, three identity fields for each device, scalar, peer share
        byte[] initiator = PairingExchange.identity(args[3], args[4], args[5]), responder = PairingExchange.identity(args[6], args[7], args[8]);
        PairingExchange exchange = new PairingExchange(args[0].equals("initiator"), args[1], args[2], initiator, responder, HEX.parseHex(args[9]));
        try {
            PairingExchange.Keys keys = exchange.finish(HEX.parseHex(args[10]));
            System.out.println(String.join(" ", HEX.formatHex(exchange.share), HEX.formatHex(keys.confirmation), HEX.formatHex(keys.session), HEX.formatHex(keys.initiatorKey), HEX.formatHex(keys.responderKey)));
        } catch (java.io.IOException rejected) { System.out.println("rejected"); }
    }
}
