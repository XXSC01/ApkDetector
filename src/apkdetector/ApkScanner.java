package apkdetector;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * APK 静态扫描主流程：
 * 解包 → Manifest 权限/包名 → DEX 字符串与敏感 API → 加壳特征 → 风险打分。
 * 纯静态分析，不安装、不运行样本。
 */
public final class ApkScanner {

    private final File apkFile;

    public ApkScanner(File file) {
        this.apkFile = file;
    }

    public Report scan() throws Exception {
        Report r = new Report();
        r.fileName = apkFile.getName();
        r.sha256 = sha256(apkFile);

        Set<String> allStrings = new HashSet<>();
        List<String> methodRefs = new ArrayList<>();

        try (ZipFile zip = new ZipFile(apkFile)) {
            // 1. Manifest 解析
            ManifestParser mp = ManifestParser.parse(zip);
            r.packageName = mp.getPackageName();
            r.permissions.addAll(matchDangerousPerms(mp.getPermissions()));

            // 2. 遍历 DEX 与 assets/so 清单
            Set<String> packerNames = new HashSet<>();
            for (ZipEntry e : zip.stream().toArray(ZipEntry[]::new)) {
                String n = e.getName();
                if (n.matches("classes\\d*\\.dex")) {
                    byte[] dex = readAll(zip.getInputStream(e));
                    DexScanner ds = new DexScanner(dex);
                    allStrings.addAll(ds.allStrings());
                    for (DexScanner.ClassInfo ci : ds.classes) {
                        for (int idx : ci.invoked) methodRefs.add(ds.methodRef(idx));
                    }
                    r.dexCount++;
                }
                // 记录可能的壳 so / assets 文件名
                String low = n.toLowerCase();
                for (String[] p : RuleSet.PACKERS) {
                    if (low.contains(p[0])) packerNames.add(p[1] + " (" + n + ")");
                }
            }

            // 3. 敏感 API 匹配
            r.behaviorHits.addAll(matchBehavior(methodRefs));

            // 4. 加壳识别
            r.packers.addAll(packerNames);

            // 5. IOC 提取
            r.iocs.addAll(RuleSet.extractIoc(new ArrayList<>(allStrings)));
        }

        r.score = score(r);
        return r;
    }

    // ---- 规则匹配与打分 ----

    private List<String> matchDangerousPerms(List<String> perms) {
        List<String> out = new ArrayList<>();
        for (String p : perms) {
            for (String[] d : RuleSet.DANGEROUS_PERMS) {
                if (d[0].equals(p)) { out.add(d[1] + "  [" + p + "]"); break; }
            }
        }
        return out;
    }

    private List<String> matchBehavior(List<String> refs) {
        List<String> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String ref : refs) {
            for (String[] b : RuleSet.BEHAVIOR) {
                if (ref.startsWith(b[0]) && seen.add(b[1])) {
                    out.add(b[1] + "  ->  " + ref);
                }
            }
        }
        return out;
    }

    /** 权重累加映射到 0-100：行为/权限按表内权重，加壳每项 +8，IOC 每项 +3。 */
    private int score(Report r) {
        int w = 0;
        for (String hit : r.permissions) {
            for (String[] p : RuleSet.DANGEROUS_PERMS) {
                if (hit.contains(p[0])) { w += Integer.parseInt(p[2]); break; }
            }
        }
        for (String hit : r.behaviorHits) {
            for (String[] b : RuleSet.BEHAVIOR) {
                if (hit.startsWith(b[1])) { w += Integer.parseInt(b[2]); break; }
            }
        }
        w += r.packers.size() * 8;
        w += r.iocs.size() * 3;
        return Math.min(100, w);
    }

    // ---- 工具 ----

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        in.close();
        return out.toByteArray();
    }

    private static String sha256(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new java.io.FileInputStream(f)) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) md.update(buf, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest()) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
