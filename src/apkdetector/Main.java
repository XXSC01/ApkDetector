package apkdetector;

import java.io.File;

/**
 * 命令行入口：
 *   java apkdetector.Main <app.apk> [app2.apk ...]
 * 纯 JDK 运行，不需要 root，不联网。
 */
public final class Main {

    public static void main(String[] args) {
        if (args.length == 0) {
            System.out.println("用法: java apkdetector.Main <app.apk> [app2.apk ...]");
            return;
        }
        for (String path : args) {
            File f = new File(path);
            if (!f.exists() || !f.isFile()) {
                System.out.println("[跳过] 文件不存在: " + path);
                continue;
            }
            try {
                Report r = new ApkScanner(f).scan();
                System.out.println("==================================================");
                System.out.println(r);
            } catch (Exception e) {
                System.out.println("[解析失败] " + path + " : " + e.getMessage());
            }
        }
    }
}
