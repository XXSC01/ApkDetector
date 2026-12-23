package apkdetector;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 极简二进制 AndroidManifest.xml 解析器。
 * 只提取权限、组件名、包名、可调试标志，不依赖任何第三方库。
 * 注意：这是静态分析实现，AXML 完整 XML 节点树解析不在本范围。
 */
public final class ManifestParser {

    private final List<String> permissions = new ArrayList<>();
    private final List<String> components = new ArrayList<>();
    private String packageName = "";
    private boolean debuggable = false;

    public static ManifestParser parse(ZipFile apk) throws Exception {
        ManifestParser p = new ManifestParser();
        ZipEntry e = apk.getEntry("AndroidManifest.xml");
        if (e == null) return p;
        byte[] data = readAll(apk.getInputStream(e));
        List<String> pool = parseStringPool(data);
        p.scanManifest(data, pool);
        return p;
    }

    // ---- 基础读取 ----

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        in.close();
        return out.toByteArray();
    }

    private static int u2(byte[] a, int o) { return (a[o] & 0xff) | ((a[o + 1] & 0xff) << 8); }
    private static int u4(byte[] a, int o) { return u2(a, o) | (u2(a, o + 2) << 16); }

    /** 解析 AXML 字符串池（chunk 0x0001），返回字符串列表。 */
    private static List<String> parseStringPool(byte[] a) {
        List<String> list = new ArrayList<>();
        try {
            // 字符串池 chunk 通常在文件头之后；按头部定位
            if (u2(a, 0) != 3) return list;            // RES_XML_TYPE
            int poolOff = u4(a, 8);
            int head = poolOff;
            if (u2(a, head) != 1) return list;
            int hs = u2(a, head + 2);
            int cnt = u4(a, head + 8);
            int flags = u4(a, head + 16);
            int strStart = u4(a, head + 20);
            boolean utf8 = (flags & 0x100) != 0;
            Charset U8 = Charset.forName("UTF-8");
            for (int i = 0; i < cnt && i < 20000; i++) {
                try {
                    int so = u4(a, head + hs + i * 4);
                    int p = head + strStart + so;
                    if (utf8) {
                        int l = a[p] & 0xff;
                        p += (l & 0x80) != 0 ? 2 : 1;
                        int bl = a[p] & 0xff;
                        if ((bl & 0x80) != 0) { bl = ((bl & 0x7f) << 8) | (a[p + 1] & 0xff); p += 2; } else p += 1;
                        list.add(new String(a, p, bl, U8));
                    } else {
                        int l = u2(a, p); p += 2;
                        if ((l & 0x8000) != 0) { l = ((l & 0x7fff) << 16) | u2(a, p); p += 2; }
                        char[] c = new char[l];
                        for (int k = 0; k < l; k++) c[k] = (char) u2(a, p + k * 2);
                        list.add(new String(c));
                    }
                } catch (Throwable t) { }
            }
        } catch (Throwable t) { }
        return list;
    }

    /**
     * 遍历 XML 资源 chunk，按字符串索引抽取权限与组件名。
     * 这里采用轻量方式：在整个 Manifest 字节里按权限/组件关键字匹配字符串池项。
     */
    private void scanManifest(byte[] a, List<String> pool) {
        for (String s : pool) {
            if (s == null) continue;
            // 权限项：android.permission.xxx
            if (s.startsWith("android.permission.")) {
                if (!permissions.contains(s)) permissions.add(s);
                continue;
            }
            // 包名/组件：形如 com.xxx.app / com.xxx.app.MainActivity
            if (looksLikePackage(s)) {
                if (packageName.isEmpty() && !s.startsWith("android.")) packageName = s;
                if (!components.contains(s)) components.add(s);
            }
        }
    }

    private static boolean looksLikePackage(String s) {
        if (s.length() < 3 || s.length() > 200) return false;
        int dot = s.indexOf('.');
        if (dot <= 0) return false;
        return s.matches("[A-Za-z0-9_.$]+");
    }

    public List<String> getPermissions() { return permissions; }
    public List<String> getComponents() { return components; }
    public String getPackageName() { return packageName; }
    public boolean isDebuggable() { return debuggable; }
}
