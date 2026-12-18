package ca.codebam.sopspass.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.util.Log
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
  val appPackage: String?,
  val usernameId: AutofillId?,
  val passwordId: AutofillId?,
  val otpId: AutofillId?,
)

class AutofillActivity : ReactActivity() {

  private var sessionId: Long = 0L
  private var requestData: AutofillRequestData? = null
  private var completed: Boolean = false

  override fun onCreate(savedInstanceState: Bundle?) {
    sessionId = sessionCounter.incrementAndGet()
    requestData = extractRequestData(intent)
    synchronized(sessionLock) {
      activeSession = ActiveSession(
        sessionId = sessionId,
        request = requestData!!,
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
      ) {},
    )
  }

  override fun invokeDefaultOnBackPressed() {
    cancelAutofill()
  }

  override fun onDestroy() {
    synchronized(sessionLock) {
      if (activeSession?.sessionId == sessionId) {
        activeSession = null
      }
    }
    super.onDestroy()
  }

  fun completeAutofill(username: String?, password: String?, otp: String?) {
    runOnUiThread {
      if (completed || isFinishing) return@runOnUiThread
      completed = true

      val req = requestData
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O || req == null) {
        setResult(Activity.RESULT_CANCELED)
        finish()
        return@runOnUiThread
      }

      val label = username?.takeIf { it.isNotBlank() } ?: "sops-pass"
      val subtitle = req.webDomain ?: req.appPackage ?: "Autofill with sops-pass"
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
        return@runOnUiThread
      }

      val replyIntent = Intent().apply {
        putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
      }
      setResult(Activity.RESULT_OK, replyIntent)
      finish()
    }
  }

  fun cancelAutofill() {
    runOnUiThread {
      if (completed || isFinishing) return@runOnUiThread
      completed = true
      setResult(Activity.RESULT_CANCELED)
      finish()
    }
  }

  private fun extractRequestData(sourceIntent: Intent?): AutofillRequestData {
    return AutofillRequestData(
      webDomain = sourceIntent?.getStringExtra(EXTRA_WEB_DOMAIN)?.takeIf { it.isNotBlank() },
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
    val sessionId: Long,
    val request: AutofillRequestData,
    val activityRef: WeakReference<AutofillActivity>,
  )

  companion object {
    private const val TAG = "AutofillActivity"
    const val EXTRA_WEB_DOMAIN = "ca.codebam.sopspass.autofill.WEB_DOMAIN"
    const val EXTRA_APP_PACKAGE = "ca.codebam.sopspass.autofill.APP_PACKAGE"
    const val EXTRA_USERNAME_ID = "ca.codebam.sopspass.autofill.USERNAME_ID"
    const val EXTRA_PASSWORD_ID = "ca.codebam.sopspass.autofill.PASSWORD_ID"
    const val EXTRA_OTP_ID = "ca.codebam.sopspass.autofill.OTP_ID"

    private val sessionLock = Any()
    private val sessionCounter = AtomicLong(0L)
    private var activeSession: ActiveSession? = null

    fun currentRequest(): AutofillRequestData? = synchronized(sessionLock) {
      val session = activeSession ?: return null
      val activity = session.activityRef.get()
      if (activity == null || activity.isFinishing || activity.isDestroyed) {
        activeSession = null
        return null
      }
      session.request
    }

    fun completeActive(username: String?, password: String?, otp: String?) {
      val activity = synchronized(sessionLock) { activeSession?.activityRef?.get() }
      activity?.completeAutofill(username, password, otp)
    }

    fun cancelActive() {
      val activity = synchronized(sessionLock) { activeSession?.activityRef?.get() }
      activity?.cancelAutofill()
    }
  }
}
