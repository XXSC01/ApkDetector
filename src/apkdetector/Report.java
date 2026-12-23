package apkdetector;

import java.util.ArrayList;
import java.util.List;

/** 单次扫描结果汇总。 */
public class Report {

    public String fileName = "";
    public String packageName = "";
    public String sha256 = "";
    public int score;                       // 0-100，越高越可疑
    public final List<String> permissions = new ArrayList<>();
    public final List<String> behaviorHits = new ArrayList<>();
    public final List<String> packers = new ArrayList<>();
    public final List<String> iocs = new ArrayList<>();
    public int dexCount;

    public String verdict() {
        if (score >= 40) return "高危";
        if (score >= 20) return "可疑";
        if (score >= 5) return "需关注";
        return "未见明显风险";
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("文件: ").append(fileName).append('\n');
        if (!packageName.isEmpty()) sb.append("包名: ").append(packageName).append('\n');
        if (!sha256.isEmpty()) sb.append("SHA-256: ").append(sha256).append('\n');
        sb.append("DEX 数量: ").append(dexCount).append('\n');
        sb.append("风险评分: ").append(score).append("/100  ->  ").append(verdict()).append('\n');

        sb.append("\n[危险权限] ");
        if (permissions.isEmpty()) sb.append("无");
        else sb.append(permissions.size()).append(" 项");
        for (String p : permissions) sb.append("\n  - ").append(p);

        sb.append("\n\n[敏感行为] ");
        if (behaviorHits.isEmpty()) sb.append("无");
        for (String h : behaviorHits) sb.append("\n  - ").append(h);

        sb.append("\n\n[加壳/保护] ");
        if (packers.isEmpty()) sb.append("未识别");
        for (String p : packers) sb.append("\n  - ").append(p);

        sb.append("\n\n[IOC 可疑线索] ");
        if (iocs.isEmpty()) sb.append("无");
        for (String i : iocs) sb.append("\n  - ").append(i);

        sb.append("\n");
        return sb.toString();
    }
}
