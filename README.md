# easy-2fa

极简开箱即用的 Java 2FA（TOTP / RFC 6238）工具包，兼容 JDK 8+ 及所有主流动态口令 App（Google Authenticator、Microsoft Authenticator 等）。

## 一、快速引入

### Maven

```xml
<dependency>
    <groupId>io.github.sweet77-zsx</groupId>
    <artifactId>easy-2fa</artifactId>
    <version>1.0.0</version>
</dependency>
```

### Gradle

```groovy
implementation 'io.github.sweet77-zsx:easy-2fa:1.0.0'
```

## 二、3 行代码使用

```java
import io.github.sweet77zsx.twofa.Easy2FA;

// 1. 绑定阶段：为用户生成密钥（保存到数据库）与二维码 Base64（直接返给前端 <img src="...">）
String secret = Easy2FA.generateSecret();
String qrBase64 = Easy2FA.generateQrCodeBase64(secret, "zhangsan", "MyApp");

// 2. 登录校验：验证用户输入的 6 位动态码（默认容错 ±30 秒）
boolean passed = Easy2FA.verify(secret, userInputCode);
```

## 三、API 一览

| 方法 | 说明 |
| --- | --- |
| `Easy2FA.generateSecret()` | 生成 32 位随机 Base32 密钥 |
| `Easy2FA.buildOtpAuthUri(secret, account, issuer)` | 构造标准 `otpauth://totp/...` 链接 |
| `Easy2FA.generateQrCodeBase64(secret, account, issuer)` | 生成 `data:image/png;base64,...` 二维码（默认 256px） |
| `Easy2FA.generateQrCodeBase64(secret, account, issuer, size)` | 生成指定尺寸二维码 Data URL |
| `Easy2FA.generateQrCodePng(secret, account, issuer, size)` | 生成 PNG 原始字节数组 |
| `Easy2FA.generateCode(secret)` | 生成当前 6 位动态验证码 |
| `Easy2FA.verify(secret, code)` | 校验动态验证码（默认前后 1 个窗口 ±30 秒容错） |
| `Easy2FA.verify(secret, code, window)` | 自定义窗口容错数校验（`0` 表示严格当前 30 秒） |

---

## 四、发布到 Maven Central 操作清单

本项目已完成 Maven Central 规范配置（`sources.jar`、`javadoc.jar`、GPG 签名、`central-publishing-maven-plugin`），按以下 4 步即可正式公开发布：

### 1. 注册 Central Portal 并验证命名空间
1. 使用 GitHub 账号登录 [Sonatype Central Portal](https://central.sonatype.com/)。
2. `io.github.sweet77-zsx` 命名空间会自动关联到你的 GitHub 账号（如提示验证，按页面指引在 GitHub 建一个指定名称的临时空仓库即可秒过）。
3. 进入右上角头像 → **View Account** → **Generate User Token**，记下生成的 `username` 与 `password`。

### 2. 配置本地 Maven `settings.xml`
在 Maven `settings.xml` 的 `<servers>` 中添加：

```xml
<server>
    <id>central</id>
    <username>你的Central_Portal_Token_Username</username>
    <password>你的Central_Portal_Token_Password</password>
</server>
```

### 3. 生成并上传 GPG 公钥（仅首次需要）
安装 [Gpg4win](https://www.gpg4win.org/) 后执行：

```bash
gpg --gen-key
gpg --list-keys
gpg --keyserver keyserver.ubuntu.com --send-keys 你的公钥ID
```

### 4. 一键发布到 Maven Central

```bash
mvn clean deploy -Prelease
```

发布成功后约 10~30 分钟即可在全球 Maven Central 与阿里云镜像中直接搜索并引入。

## License

[MIT License](LICENSE)
