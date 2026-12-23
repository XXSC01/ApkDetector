package apkdetector;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 极简 DEX 解析与敏感 API 扫描器。
 * 提取字符串池、类型、方法引用，并逐条扫描方法字节码里的敏感调用。
 * 纯 Java 实现，不依赖 DEX 库。
 */
public final class DexScanner {

    public static class ClassInfo {
        public String name;
        public Set<Integer> invoked = new HashSet<>();
        public Set<Integer> typeRefs = new HashSet<>();
        public List<List<String>> methodStrings = new ArrayList<>();
    }

    private final byte[] b;
    private String[] strings = new String[0];
    private String[] types = new String[0];
    private int[] mClass = new int[0], mName = new int[0];
    public final List<ClassInfo> classes = new ArrayList<>();
    private int pos;

    // DEX 指令宽度表（单位：16 位代码单元），未列出的按 1 处理
    private static final int[] W = new int[256];
    static {
        java.util.Arrays.fill(W, 1);
        int[][] r = {
            {0x02,2},{0x03,3},{0x05,2},{0x06,3},{0x08,2},{0x09,3},{0x13,2},{0x14,3},
            {0x15,2},{0x16,2},{0x17,3},{0x18,5},{0x19,2},{0x1a,2},{0x1b,3},{0x1c,2},
            {0x1f,2},{0x20,2},{0x22,2},{0x23,2},{0x24,3},{0x25,3},{0x26,3},{0x29,2},
            {0x2a,3},{0x2b,3},{0x2c,3},{0xfa,4},{0xfb,4},{0xfc,3},{0xfd,3},{0xfe,2},{0xff,2}
        };
        for (int[] x : r) W[x[0]] = x[1];
        for (int i = 0x2d; i <= 0x3d; i++) W[i] = 2;
        for (int i = 0x44; i <= 0x6d; i++) W[i] = 2;
        for (int i = 0x6e; i <= 0x72; i++) W[i] = 3;
        for (int i = 0x74; i <= 0x78; i++) W[i] = 3;
        for (int i = 0x90; i <= 0xaf; i++) W[i] = 2;
        for (int i = 0xd0; i <= 0xe2; i++) W[i] = 2;
    }

    public DexScanner(byte[] data) {
        b = data;
        try { parse(); } catch (Throwable t) { }
    }

    private int u1(int o) { return b[o] & 0xff; }
    private int u2(int o) { return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8); }
    private int u4(int o) { return u2(o) | (u2(o + 2) << 16); }

    private int uleb() {
        int r = 0, s = 0, c;
        do { c = b[pos++] & 0xff; r |= (c & 0x7f) << s; s += 7; }
        while ((c & 0x80) != 0 && s < 35);
        return r;
    }

    private void parse() {
        int sSize = u4(0x38), sOff = u4(0x3C);
        int tSize = u4(0x40), tOff = u4(0x44);
        int mSize = u4(0x58), mOff = u4(0x5C);
        int cSize = u4(0x60), cOff = u4(0x64);

        strings = new String[sSize];
        for (int i = 0; i < sSize; i++) {
            try { pos = u4(sOff + i * 4); int len = uleb(); strings[i] = mutf8(pos, len); }
            catch (Throwable e) { strings[i] = ""; }
        }
        types = new String[tSize];
        for (int i = 0; i < tSize; i++) {
            try { types[i] = strings[u4(tOff + i * 4)]; }
            catch (Throwable e) { types[i] = ""; }
        }
        mClass = new int[mSize]; mName = new int[mSize];
        for (int i = 0; i < mSize; i++) {
            int o = mOff + i * 8;
            mClass[i] = u2(o); mName[i] = u4(o + 4);
        }
        for (int i = 0; i < cSize; i++) {
            try { parseClass(cOff + i * 32); } catch (Throwable e) { }
        }
    }

    private String mutf8(int p, int len) {
        char[] c = new char[len]; int n = 0;
        while (n < len) {
            int a = b[p++] & 0xff;
            if (a < 0x80) c[n++] = (char) a;
            else if ((a & 0xe0) == 0xc0) { int x = b[p++] & 0x3f; c[n++] = (char) (((a & 0x1f) << 6) | x); }
            else if ((a & 0xf0) == 0xe0) { int x = b[p++] & 0x3f, y = b[p++] & 0x3f; c[n++] = (char) (((a & 0x0f) << 12) | (x << 6) | y); }
            else c[n++] = '?';
        }
        return new String(c, 0, n);
    }

    public String methodRef(int idx) {
        try { return types[mClass[idx]] + "->" + strings[mName[idx]]; }
        catch (Throwable e) { return ""; }
    }

    private void parseClass(int o) {
        ClassInfo ci = new ClassInfo();
        ci.name = types[u4(o)];
        classes.add(ci);
        int cdo = u4(o + 24);
        if (cdo == 0) return;
        pos = cdo;
        int sf = uleb(), inf = uleb(), dm = uleb(), vm = uleb();
        for (int i = 0; i < sf + inf; i++) { uleb(); uleb(); }
        int[] counts = {dm, vm};
        for (int c : counts) {
            for (int i = 0; i < c; i++) {
                uleb(); uleb(); int code = uleb();
                if (code != 0) { int save = pos; try { scanCode(ci, code); } catch (Throwable e) { } pos = save; }
            }
        }
    }

    private void scanCode(ClassInfo ci, int co) {
        int size = u4(co + 12);
        int p = co + 16, end = p + size * 2;
        if (end > b.length) end = b.length;
        List<String> ms = new ArrayList<>();
        while (p < end - 1) {
            int op = u1(p), w;
            if (op == 0) {
                int hi = u1(p + 1);
                if (hi == 1) w = 4 + u2(p + 2) * 2;
                else if (hi == 2) w = 2 + u2(p + 2) * 4;
                else if (hi == 3) { int ew = u2(p + 2); long n = u4(p + 4) & 0xffffffffL; w = (int) (4 + (n * ew + 1) / 2); }
                else w = 1;
            } else {
                w = W[op];
                if (op == 0x1a) ms.add(strings[u2(p + 2)]);
                else if (op == 0x1b) ms.add(strings[u4(p + 2)]);
                else if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) || op == 0xfa || op == 0xfb) ci.invoked.add(u2(p + 2));
                else if (op == 0x1c || op == 0x22) ci.typeRefs.add(u2(p + 2));
            }
            if (w <= 0) w = 1;
            p += w * 2;
        }
        if (!ms.isEmpty()) ci.methodStrings.add(ms);
    }

    /** 收集所有 DEX 字符串（用于正则 IOC 匹配）。 */
    public List<String> allStrings() {
        List<String> out = new ArrayList<>();
        for (String s : strings) if (s != null && !s.isEmpty()) out.add(s);
        return out;
    }
}
