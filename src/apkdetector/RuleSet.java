package apkdetector;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * 检测器规则库：敏感 API 特征、危险权限、加壳特征、IOC 正则。
 * 自己维护规则，可按样本持续补充。
 */
public final class RuleSet {

    /** 敏感行为特征：方法引用前缀 → 说明 / 风险权重 */
    public static final String[][] BEHAVIOR = {
        // 短信
        {"Landroid/telephony/SmsMessage;->getMessageBody", "读取短信内容（验证码）", "3"},
        {"Landroid/telephony/SmsMessage;->getDisplayMessageBody", "读取短信内容（验证码）", "3"},
        {"Landroid/telephony/SmsManager;->sendTextMessage", "擅自发送短信", "2"},
        {"Landroid/telephony/SmsManager;->sendMultipartTextMessage", "擅自发送短信", "2"},
        // 无障碍滥用
        {"Landroid/accessibilityservice/AccessibilityService;->performGlobalAction", "无障碍控制手机", "2"},
        {"Landroid/accessibilityservice/AccessibilityService;->dispatchGesture", "无障碍自动点击", "2"},
        {"Landroid/view/accessibility/AccessibilityNodeInfo;->getText", "读取其他应用界面文本", "2"},
        // 悬浮窗 / 隐藏图标
        {"Landroid/WindowManager;->addView", "悬浮窗覆盖其他应用", "1"},
        {"Landroid/content/pm/PackageManager;->setComponentEnabledSetting", "隐藏应用图标", "2"},
        // 动态加载
        {"Ldalvik/system/DexClassLoader;", "运行期动态加载 DEX", "2"},
        {"Ldalvik/system/InMemoryDexClassLoader;", "内存中动态加载代码", "2"},
        // 命令执行
        {"Ljava/lang/Runtime;->exec", "执行系统命令", "1"},
        // 设备管理员 / 锁机
        {"Landroid/app/admin/DevicePolicyManager;->lockNow", "锁定设备", "2"},
        {"Landroid/app/admin/DevicePolicyManager;->wipeData", "清空设备数据", "3"},
        {"Landroid/app/admin/DevicePolicyManager;->resetPassword", "重置锁屏密码", "3"},
        // 设备标识
        {"Landroid/telephony/TelephonyManager;->getImei", "读取 IMEI", "1"},
        {"Landroid/telephony/TelephonyManager;->getDeviceId", "读取设备标识", "1"},
        {"Landroid/telephony/TelephonyManager;->getLine1Number", "读取本机号码", "1"},
        // USSD / 通知监听 / 截屏 / 录音 / 摄像头 / 定位 / 剪贴板
        {"Landroid/telephony/TelephonyManager;->sendUssdRequest", "发起 USSD 指令", "2"},
        {"Landroid/service/notification/NotificationListenerService;->getActiveNotifications", "读取通知", "2"},
        {"Landroid/media/projection/MediaProjectionManager;->createScreenCaptureIntent", "截屏录屏", "2"},
        {"Landroid/media/MediaRecorder;->setAudioSource", "录音", "1"},
        {"Landroid/hardware/camera2/CameraManager;->openCamera", "调用摄像头", "1"},
        {"Landroid/location/LocationManager;->getLastKnownLocation", "读取位置", "1"},
        {"Landroid/content/ClipboardManager;->getPrimaryClip", "读取剪贴板", "1"},
        // WebView JS 桥
        {"Landroid/webkit/WebView;->addJavascriptInterface", "WebView 注入 JS 桥", "1"},
        // 安装其他应用
        {"Landroid/content/pm/PackageInstaller;", "安装其他应用", "1"},
    };

    /** 高危权限：权重越高越可疑 */
    public static final String[][] DANGEROUS_PERMS = {
        {"android.permission.READ_SMS", "读取短信", "3"},
        {"android.permission.SEND_SMS", "发送短信", "3"},
        {"android.permission.CALL_PHONE", "拨打电话", "2"},
        {"android.permission.PROCESS_OUTGOING_CALLS", "拦截电话", "2"},
        {"android.permission.READ_PHONE_STATE", "读取手机状态", "1"},
        {"android.permission.READ_CONTACTS", "读取通讯录", "2"},
        {"android.permission.RECORD_AUDIO", "录音", "2"},
        {"android.permission.CAMERA", "摄像头", "1"},
        {"android.permission.ACCESS_FINE_LOCATION", "精确定位", "1"},
        {"android.permission.BIND_ACCESSIBILITY_SERVICE", "无障碍服务", "3"},
        {"android.permission.BIND_DEVICE_ADMIN", "设备管理员", "3"},
        {"android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", "通知监听", "2"},
        {"android.permission.SYSTEM_ALERT_WINDOW", "悬浮窗", "1"},
        {"android.permission.READ_CALL_LOG", "读取通话记录", "2"},
        {"android.permission.READ_EXTERNAL_STORAGE", "读取存储", "1"},
    };

    /** 加壳/保护特征：文件名子串 → 壳名称 */
    public static final String[][] PACKERS = {
        {"libjiagu", "360 加固"},
        {"libsecexe", "Bangcle 加固"},
        {"libsecmain", "Bangcle 加固"},
        {"libdexhelper", "SecNeo 加固"},
        {"libshell", "腾讯乐固"},
        {"libexecmain", "爱加密 ijiami"},
        {"libprotectclass", "爱加密 ijiami"},
        {"libapkprotect", "APKProtect"},
        {"libnqshield", "NQShield"},
        {"libmobisec", "阿里聚安全"},
        {"libbaiduprotect", "百度加固"},
        {"libsgmain", "阿里 SG 加固"},
        {"libpairipcore", "Google Pairip"},
    };

    // ---- IOC 正则 ----
    public static final Pattern P_TOKEN = Pattern.compile("(?<![0-9])([0-9]{8,10}):([A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])");
    public static final Pattern P_URL = Pattern.compile("(?i)\\b(?:https?|wss?|ftp)://[^\\s\"'<>\\{}|^`]{3,}");
    public static final Pattern P_TME = Pattern.compile("(?i)(?:t\\.me|telegram\\.me)/(?:joinchat/)?[A-Za-z0-9_+-]{4,40}");
    public static final Pattern P_MAIL = Pattern.compile("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,100}\\.[A-Za-z]{2,10}");
    public static final Pattern P_IP = Pattern.compile("(?<![0-9.])((?:25[0-5]|2[0-4]\\d|1?\\d?\\d)(?:\\.(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)){3})(?::(\\d{2,5}))?(?![0-9.])");
    public static final Pattern P_FB = Pattern.compile("(?i)[a-z0-9-]+\\.firebaseio\\.com|[a-z0-9-]+\\.firebasestorage\\.app|AIza[0-9A-Za-z_-]{35}");

    /** 良性域名，命中不计入可疑 IOC。 */
    public static final String[] BENIGN = {
        "google.com", "googleapis.com", "gstatic.com", "android.com", "w3.org",
        "apache.org", "xmlpull.org", "jetbrains.com", "kotlinlang.org", "github.com"
    };

    public static boolean benign(String host) {
        String h = host.toLowerCase();
        for (String b : BENIGN) if (h.equals(b) || h.endsWith("." + b)) return true;
        return false;
    }

    /** 从一批字符串里提取 IOC 命中项。 */
    public static List<String> extractIoc(List<String> strings) {
        List<String> hits = new ArrayList<>();
        for (String s : strings) {
            if (s == null || s.isEmpty()) continue;
            if (P_TOKEN.matcher(s).find()) hits.add("Telegram Bot Token: " + s.trim());
            if (P_TME.matcher(s).find()) hits.add("Telegram 链接: " + s.trim());
            if (P_MAIL.matcher(s).find()) hits.add("邮箱: " + s.trim());
            if (P_IP.matcher(s).find()) hits.add("IP 地址: " + s.trim());
            if (P_FB.matcher(s).find()) hits.add("Firebase 键: " + s.trim());
        }
        return hits;
    }
}
