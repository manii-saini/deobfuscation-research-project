package com.research.mbatest;

/**
 * Reachable MBA test methods.
 *
 * The fields below are deliberately volatile and runtime-initialised so that
 * javac/D8 cannot treat the neutral constants as compile-time constants and
 * erase the surrounding bitwise operations.
 */
public final class MbaTestDrone {

    static volatile int sZero;
    static volatile int sOnes;

    static {
        long seed = System.nanoTime() ^ ((long) android.os.Process.myPid() << 32);
        sZero = deriveZero(seed);
        sOnes = deriveOnes(seed);
    }

    private MbaTestDrone() {
    }

    private static int deriveZero(long seed) {
        return (int) (seed & 0L);
    }

    private static int deriveOnes(long seed) {
        return ~deriveZero(seed);
    }

    /**
     * Test 1: basic MBA identity, equivalent to x + y in 32-bit arithmetic.
     * Source form: (x ^ y) + 2 * (x & y)
     */
    public static int mbaAddBasic(int x, int y) {
        return (x ^ y) + 2 * (x & y);
    }

    /**
     * Test 2: composed MBA identity with neutral XOR/OR/AND/shift/subtract
     * operations and a double NOT. Equivalent to x + y.
     */
    public static int mbaComposed(int x, int y) {
        int z = sZero;
        int m = sOnes;

        int a = (x ^ z) | z;
        int b = (y | z) ^ z;

        int p = a ^ b;
        int q = (a & b) & m;
        int s = p + (q << 1);

        int t = (s ^ z) | z;
        t = t & m;
        t = t << z;
        t = t >> z;
        t = t >>> z;
        t = t - z;
        t = ~(~t);
        return t;
    }

    /**
     * Test 2b: literal-neutral variant. Keeps literal 0 and -1 constants so
     * instruction forms such as xor-int/lit8 0 and and-int/lit8 -1 survive.
     */
    public static int mbaAddLiteralNeutral(int x, int y) {
        int p = (x ^ 0) | 0;
        int q = (y | 0) ^ 0;
        int s = (p ^ q) + 2 * ((p & q) & 0xFFFFFFFF);
        int t = (s ^ 0) | 0;
        t = t & -1;
        t = ~(~t);
        return t - 0;
    }

    /**
     * Test 3: clean control method, no MBA bitwise masking.
     */
    public static int cleanAdd(int x, int y) {
        return x + y;
    }

    /**
     * Optional guarded dispatcher. Some MBA detectors look for an MBA
     * expression reachable under a conditional branch; this keeps both a
     * straight-line and a guarded path in the DEX.
     */
    public static int guardedAdd(int x, int y, boolean useMba) {
        if (useMba) {
            return mbaComposed(x, y);
        }
        return mbaAddBasic(x, y);
    }

    /**
     * Branch-guarded MBA variant. Both sides of the conditional contain a
     * genuine MBA identity, in case a detector requires an MBA expression to
     * live under a conditional branch guard.
     */
    public static int mbaAddBranchGuarded(int x, int y, boolean flag) {
        int r;
        if (flag) {
            r = (x ^ y) + 2 * (x & y);
        } else {
            r = (x | y) + (x & y);
        }
        return r;
    }

    /**
     * Test 4: exercise positive, negative, zero and boundary-oriented inputs.
     * Inputs are partly runtime-derived so no whole-call constant folding is
     * possible. All four implementations must agree.
     */
    public static String runAll(int runtimeX, int runtimeY) {
        int[][] cases = new int[][] {
                {runtimeX, runtimeY},
                {7, 11},
                {42, 100},
                {-12345, -6789},
                {-1, 1},
                {0, 0},
                {0, 0x7FFFFFFF},
                {0x7FFFFFFF, 1},
                {Integer.MIN_VALUE, -1},
                {0x5A5A5A5A, 0xA5A5A5A5},
                {0x40000000, 0x40000000}
        };

        StringBuilder sb = new StringBuilder();
        sb.append("MBA Test Drone\n");
        sb.append("runtime inputs: x=").append(runtimeX)
          .append(" y=").append(runtimeY).append('\n');

        int checksum = 0;
        for (int i = 0; i < cases.length; i++) {
            int x = cases[i][0];
            int y = cases[i][1];

            int basic = mbaAddBasic(x, y);
            int composed = mbaComposed(x, y);
            int literal = mbaAddLiteralNeutral(x, y);
            int clean = cleanAdd(x, y);
            int guarded = guardedAdd(x, y, (i & 1) == 0);
            int branchGuarded = mbaAddBranchGuarded(x, y, (i & 1) == 0);

            if (basic != clean || composed != clean || literal != clean
                    || guarded != clean || branchGuarded != clean) {
                throw new IllegalStateException("MBA identity mismatch at case " + i
                        + ": basic=" + basic + " composed=" + composed
                        + " literal=" + literal + " guarded=" + guarded
                        + " branchGuarded=" + branchGuarded
                        + " clean=" + clean);
            }

            checksum ^= basic ^ composed ^ literal ^ clean ^ guarded ^ branchGuarded;
            sb.append("case ").append(i)
              .append(": x=").append(x)
              .append(" y=").append(y)
              .append(" mbaBasic=").append(basic)
              .append(" mbaComposed=").append(composed)
              .append(" mbaLiteral=").append(literal)
              .append(" clean=").append(clean)
              .append(" guarded=").append(guarded)
              .append(" branchGuarded=").append(branchGuarded)
              .append('\n');
        }
        sb.append("checksum=").append(checksum).append('\n');
        sb.append("all_mba_identities_match=true\n");
        return sb.toString();
    }
}
