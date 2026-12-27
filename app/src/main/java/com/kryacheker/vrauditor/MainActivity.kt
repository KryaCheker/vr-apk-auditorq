package com.kryacheker.vrauditor

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest

class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView

    // Разрешения, которые редко нужны обычной VR-игре и требуют повышенного внимания
    private val riskyPermissions = setOf(
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.RECEIVE_BOOT_COMPLETED",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.WRITE_SETTINGS"
    )

    private val pickApkLauncher = registerForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            inspectApk(uri)
        } else {
            statusText.text = "Файл не выбран."
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pickButton = Button(this).apply {
            text = "Выбрать APK для проверки"
            setOnClickListener {
                pickApkLauncher.launch("application/vnd.android.package-archive")
            }
        }

        statusText = TextView(this).apply {
            text = "Нажми кнопку и выбери APK из загрузок."
            setPadding(24, 24, 24, 24)
        }

        val scrollView = ScrollView(this).apply {
            addView(statusText)
        }

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 24, 24, 24)
            addView(pickButton)
            addView(scrollView)
        }

        setContentView(layout)
    }

    private fun inspectApk(uri: Uri) {
        try {
            val tempApk = File(cacheDir, "check_target.apk")

            contentResolver.openInputStream(uri)?.use { input ->
                FileOutputStream(tempApk).use { output ->
                    input.copyTo(output)
                }
            } ?: run {
                statusText.text = "Не удалось прочитать файл."
                return
            }

            val sha256 = calculateSha256(tempApk)
            val flags = PackageManager.GET_PERMISSIONS

            val packageInfo: PackageInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageArchiveInfo(
                    tempApk.absolutePath,
                    PackageManager.PackageInfoFlags.of(flags.toLong())
                )
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageArchiveInfo(tempApk.absolutePath, flags)
            }

            if (packageInfo == null) {
                statusText.text = "Файл повреждён или это не валидный APK."
                return
            }

            val permissions = packageInfo.requestedPermissions?.toList().orEmpty()
            val foundRisky = permissions.filter { it in riskyPermissions }

            val verdict = when {
                foundRisky.isNotEmpty() -> "🔴 КРАСНЫЙ: найдены опасные разрешения"
                permissions.isEmpty() -> "🟢 ЗЕЛЁНЫЙ: разрешения не запрошены"
                else -> "🟡 ЖЁЛТЫЙ: проверь источник файла"
            }

            val report = buildString {
                appendLine("Пакет: ${packageInfo.packageName}")
                appendLine("Версия: ${packageInfo.versionName ?: "?"} (${packageInfo.longVersionCode})")
                appendLine("SHA-256: $sha256")
                appendLine("Вердикт: $verdict")
                appendLine()
                appendLine("Опасные флаги (${foundRisky.size}):")
                if (foundRisky.isEmpty()) {
                    appendLine("— нет")
                } else {
                    foundRisky.forEach { appendLine("• $it") }
                }
                appendLine()
                appendLine("Все разрешения (${permissions.size}):")
                permissions.forEach { appendLine("• $it") }
            }

            statusText.text = report
            tempApk.delete()
        } catch (e: Exception) {
            statusText.text = "Ошибка при анализе: ${e.localizedMessage}"
        }
    }

    private fun calculateSha256(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            var read = input.read(buffer)
            while (read != -1) {
                digest.update(buffer, 0, read)
                read = input.read(buffer)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
