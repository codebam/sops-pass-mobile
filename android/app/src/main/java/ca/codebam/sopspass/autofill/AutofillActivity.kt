package ca.codebam.sopspass.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.util.Log
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import ca.codebam.sopspass.BuildConfig
import ca.codebam.sopspass.R
import com.facebook.react.ReactActivity
import com.facebook.react.ReactActivityDelegate
import com.facebook.react.defaults.DefaultNewArchitectureEntryPoint.fabricEnabled
import com.facebook.react.defaults.DefaultReactActivityDelegate
import expo.modules.ReactActivityDelegateWrapper
import java.lang.ref.WeakReference
import java.util.concurrent.atomic.AtomicLong

data class AutofillRequestData(
  val webDomain: String?,
  val webScheme: String?,
  val appPackage: String?,
  val usernameId: AutofillId?,
  val passwordId: AutofillId?,
  val otpId: AutofillId?,
)

class AutofillActivity : ReactActivity() {

  private var sessionId: String = ""
  private var requestData: AutofillRequestData? = null
  private var completed: Boolean = false

  override fun onCreate(savedInstanceState: Bundle?) {
    window.setFlags(
      WindowManager.LayoutParams.FLAG_SECURE,
      WindowManager.LayoutParams.FLAG_SECURE,
    )
    val newSessionId = sessionCounter.incrementAndGet().toString()
    val parsed = extractRequestData(intent)
    sessionId = newSessionId
    requestData = parsed
    synchronized(sessionLock) {
      pruneDeadSessionsLocked()
      sessions[newSessionId] = ActiveSession(
        sessionId = newSessionId,
        request = parsed,
        activityRef = WeakReference(this),
      )
    }
    super.onCreate(null)
  }

  override fun getMainComponentName(): String = "SopsPassAutofill"

  override fun createReactActivityDelegate(): ReactActivityDelegate {
    return ReactActivityDelegateWrapper(
      this,
      BuildConfig.IS_NEW_ARCHITECTURE_ENABLED,
      object : DefaultReactActivityDelegate(
        this,
        mainComponentName,
        fabricEnabled,
      ) {
        override fun getLaunchOptions(): Bundle? = Bundle().apply {
          putString("sessionId", this@AutofillActivity.sessionId)
        }
      },
    )
  }

  override fun invokeDefaultOnBackPressed() {
    cancelAutofill()
  }

  override fun onDestroy() {
    removeSession()
    super.onDestroy()
  }

  private fun removeSession() {
    val id = sessionId
    if (id.isEmpty()) return
    synchronized(sessionLock) {
      if (sessions[id]?.activityRef?.get() === this) {
        sessions.remove(id)
      }
    }
  }

  fun completeAutofill(
    username: String?,
    password: String?,
    otp: String?,
    onResult: ((Boolean, String?) -> Unit)? = null,
  ) {
    runOnUiThread {
      if (completed || isFinishing || isDestroyed) {
        removeSession()
        onResult?.invoke(false, "SESSION_CLOSED")
        return@runOnUiThread
      }
      completed = true
      removeSession()

      try {
        val req = requestData
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || req == null) {
          setResult(Activity.RESULT_CANCELED)
          finish()
          onResult?.invoke(false, "INVALID_REQUEST")
          return@runOnUiThread
        }

        val label = username?.takeIf { it.isNotBlank() } ?: "sops-pass"
        val subtitle = when {
          req.webScheme.equals("http", ignoreCase = true) && req.webDomain != null ->
            "http://${req.webDomain}"
          req.webDomain != null -> req.webDomain
          req.appPackage != null -> req.appPackage
          else -> "Autofill with sops-pass"
        }
        val presentation = RemoteViews(packageName, R.layout.autofill_suggestion).apply {
          setTextViewText(R.id.autofill_title, label)
          setTextViewText(R.id.autofill_subtitle, subtitle)
        }

        var hasAnyValue = false
        val dataset: Dataset? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
          val presentations = Presentations.Builder()
            .setMenuPresentation(presentation)
            .build()
          val datasetBuilder = Dataset.Builder(presentations)

          if (req.usernameId != null && !username.isNullOrEmpty()) {
            datasetBuilder.setField(
              req.usernameId,
              Field.Builder().setValue(AutofillValue.forText(username)).build(),
            )
            hasAnyValue = true
          }
          if (req.passwordId != null && !password.isNullOrEmpty()) {
            datasetBuilder.setField(
              req.passwordId,
              Field.Builder().setValue(AutofillValue.forText(password)).build(),
            )
            hasAnyValue = true
          }
          if (req.otpId != null && !otp.isNullOrEmpty()) {
            datasetBuilder.setField(
              req.otpId,
              Field.Builder().setValue(AutofillValue.forText(otp)).build(),
            )
            hasAnyValue = true
          }

          if (hasAnyValue) datasetBuilder.build() else null
        } else {
          @Suppress("DEPRECATION")
          val datasetBuilder = Dataset.Builder(presentation)

          @Suppress("DEPRECATION")
          if (req.usernameId != null && !username.isNullOrEmpty()) {
            datasetBuilder.setValue(req.usernameId, AutofillValue.forText(username))
            hasAnyValue = true
          }
          @Suppress("DEPRECATION")
          if (req.passwordId != null && !password.isNullOrEmpty()) {
            datasetBuilder.setValue(req.passwordId, AutofillValue.forText(password))
            hasAnyValue = true
          }
          @Suppress("DEPRECATION")
          if (req.otpId != null && !otp.isNullOrEmpty()) {
            datasetBuilder.setValue(req.otpId, AutofillValue.forText(otp))
            hasAnyValue = true
          }

          if (hasAnyValue) datasetBuilder.build() else null
        }

        if (dataset == null) {
          Log.w(
            TAG,
            "Autofill completed with no matching non-empty values " +
              "(hasUsernameId=${req.usernameId != null}, hasPasswordId=${req.passwordId != null}, " +
              "hasOtpId=${req.otpId != null})",
          )
          setResult(Activity.RESULT_CANCELED)
          finish()
          onResult?.invoke(false, "EMPTY_DATASET")
          return@runOnUiThread
        }

        val replyIntent = Intent().apply {
          putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
        }
        setResult(Activity.RESULT_OK, replyIntent)
        finish()
        onResult?.invoke(true, null)
      } catch (e: Throwable) {
        Log.e(TAG, "Failed to complete autofill session", e)
        setResult(Activity.RESULT_CANCELED)
        finish()
        onResult?.invoke(false, e.message ?: "AUTOFILL_ERROR")
      }
    }
  }

  fun cancelAutofill(onResult: ((Boolean, String?) -> Unit)? = null) {
    runOnUiThread {
      if (completed || isFinishing || isDestroyed) {
        removeSession()
        onResult?.invoke(false, "SESSION_CLOSED")
        return@runOnUiThread
      }
      completed = true
      removeSession()
      setResult(Activity.RESULT_CANCELED)
      finish()
      onResult?.invoke(true, null)
    }
  }

  private fun extractRequestData(sourceIntent: Intent?): AutofillRequestData {
    val rawDomain = sourceIntent?.getStringExtra(EXTRA_WEB_DOMAIN)?.trim()?.takeIf { it.isNotEmpty() }
    val explicitScheme = sourceIntent?.getStringExtra(EXTRA_WEB_SCHEME)?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
    val schemeSep = rawDomain?.indexOf("://") ?: -1
    val parsedScheme = if (rawDomain != null && schemeSep > 0) {
      rawDomain.substring(0, schemeSep).lowercase().takeIf { it.isNotEmpty() }
    } else {
      null
    }
    val cleanDomain = if (rawDomain != null && schemeSep > 0) {
      rawDomain.substring(schemeSep + 3).trim().takeIf { it.isNotEmpty() }
    } else {
      rawDomain
    }
    return AutofillRequestData(
      webDomain = cleanDomain,
      webScheme = explicitScheme ?: parsedScheme,
      appPackage = sourceIntent?.getStringExtra(EXTRA_APP_PACKAGE)?.takeIf { it.isNotBlank() },
      usernameId = sourceIntent?.getAutofillIdExtra(EXTRA_USERNAME_ID),
      passwordId = sourceIntent?.getAutofillIdExtra(EXTRA_PASSWORD_ID),
      otpId = sourceIntent?.getAutofillIdExtra(EXTRA_OTP_ID),
    )
  }

  @Suppress("DEPRECATION")
  private fun Intent.getAutofillIdExtra(key: String): AutofillId? {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return null
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      getParcelableExtra(key, AutofillId::class.java)
    } else {
      getParcelableExtra(key)
    }
  }

  private data class ActiveSession(
    val sessionId: String,
    val request: AutofillRequestData,
    val activityRef: WeakReference<AutofillActivity>,
  )

  companion object {
    private const val TAG = "AutofillActivity"
    const val EXTRA_WEB_DOMAIN = "ca.codebam.sopspass.autofill.WEB_DOMAIN"
    const val EXTRA_WEB_SCHEME = "ca.codebam.sopspass.autofill.WEB_SCHEME"
    const val EXTRA_APP_PACKAGE = "ca.codebam.sopspass.autofill.APP_PACKAGE"
    const val EXTRA_USERNAME_ID = "ca.codebam.sopspass.autofill.USERNAME_ID"
    const val EXTRA_PASSWORD_ID = "ca.codebam.sopspass.autofill.PASSWORD_ID"
    const val EXTRA_OTP_ID = "ca.codebam.sopspass.autofill.OTP_ID"

    private val sessionLock = Any()
    private val sessionCounter = AtomicLong(0L)
    private val sessions = mutableMapOf<String, ActiveSession>()

    private fun pruneDeadSessionsLocked() {
      val iterator = sessions.entries.iterator()
      while (iterator.hasNext()) {
        val activity = iterator.next().value.activityRef.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) {
          iterator.remove()
        }
      }
    }

    fun requestForSession(sessionId: String?): AutofillRequestData? {
      if (sessionId.isNullOrBlank()) return null
      return synchronized(sessionLock) {
        pruneDeadSessionsLocked()
        sessions[sessionId]?.request
      }
    }

    fun completeSession(
      sessionId: String?,
      username: String?,
      password: String?,
      otp: String?,
      callback: (Boolean, String?) -> Unit,
    ) {
      if (sessionId.isNullOrBlank()) {
        callback(false, "MISSING_SESSION_ID")
        return
      }
      val activity = synchronized(sessionLock) {
        pruneDeadSessionsLocked()
        sessions[sessionId]?.activityRef?.get()
      }
      if (activity == null || activity.isFinishing || activity.isDestroyed) {
        synchronized(sessionLock) {
          if (sessions[sessionId]?.activityRef?.get() === activity) {
            sessions.remove(sessionId)
          }
        }
        callback(false, "SESSION_NOT_FOUND")
        return
      }
      activity.completeAutofill(username, password, otp, callback)
    }

    fun cancelSession(
      sessionId: String?,
      callback: (Boolean, String?) -> Unit,
    ) {
      if (sessionId.isNullOrBlank()) {
        callback(false, "MISSING_SESSION_ID")
        return
      }
      val activity = synchronized(sessionLock) {
        pruneDeadSessionsLocked()
        sessions[sessionId]?.activityRef?.get()
      }
      if (activity == null || activity.isFinishing || activity.isDestroyed) {
        synchronized(sessionLock) {
          if (sessions[sessionId]?.activityRef?.get() === activity) {
            sessions.remove(sessionId)
          }
        }
        callback(false, "SESSION_NOT_FOUND")
        return
      }
      activity.cancelAutofill(callback)
    }
  }
}
