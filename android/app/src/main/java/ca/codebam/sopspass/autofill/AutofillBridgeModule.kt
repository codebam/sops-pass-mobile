package ca.codebam.sopspass.autofill

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod

class AutofillBridgeModule(
  private val reactContext: ReactApplicationContext,
) : ReactContextBaseJavaModule(reactContext) {

  override fun getName(): String = "SopsPassAutofill"

  @ReactMethod
  fun getRequest(sessionId: String?, promise: Promise) {
    val req = AutofillActivity.requestForSession(sessionId)
    val map = Arguments.createMap().apply {
      putBoolean("active", req != null)
      if (req != null && !sessionId.isNullOrBlank()) putString("sessionId", sessionId) else putNull("sessionId")
      if (req?.webDomain != null) putString("webDomain", req.webDomain) else putNull("webDomain")
      if (req?.webScheme != null) putString("webScheme", req.webScheme) else putNull("webScheme")
      if (req?.appPackage != null) putString("appPackage", req.appPackage) else putNull("appPackage")
      putBoolean("hasUsername", req?.usernameId != null)
      putBoolean("hasPassword", req?.passwordId != null)
      putBoolean("hasOtp", req?.otpId != null)
    }
    promise.resolve(map)
  }

  @ReactMethod
  fun complete(sessionId: String?, username: String?, password: String?, otp: String?, promise: Promise) {
    AutofillActivity.completeSession(sessionId, username, password, otp) { ok, errorCode ->
      if (ok) {
        promise.resolve(null)
      } else {
        promise.reject(
          errorCode ?: "AUTOFILL_COMPLETE_FAILED",
          "Autofill completion failed: ${errorCode ?: "unknown"}",
        )
      }
    }
  }

  @ReactMethod
  fun cancel(sessionId: String?, promise: Promise) {
    AutofillActivity.cancelSession(sessionId) { ok, errorCode ->
      if (ok) {
        promise.resolve(null)
      } else {
        promise.reject(
          errorCode ?: "AUTOFILL_CANCEL_FAILED",
          "Autofill cancel failed: ${errorCode ?: "unknown"}",
        )
      }
    }
  }

  @ReactMethod
  fun isServiceEnabled(promise: Promise) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
      promise.resolve(false)
      return
    }
    val manager = reactContext.getSystemService(AutofillManager::class.java)
    promise.resolve(manager?.hasEnabledAutofillServices() == true)
  }

  @ReactMethod
  fun openAutofillSettings(promise: Promise) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
      promise.resolve(null)
      return
    }
    val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
      data = Uri.parse("package:${reactContext.packageName}")
    }
    try {
      startSettingsIntent(intent)
      promise.resolve(null)
    } catch (_: ActivityNotFoundException) {
      try {
        startSettingsIntent(Intent(Settings.ACTION_SETTINGS))
        promise.resolve(null)
      } catch (e: Throwable) {
        promise.reject("AUTOFILL_SETTINGS_UNAVAILABLE", e.message, e)
      }
    } catch (e: Throwable) {
      promise.reject("AUTOFILL_SETTINGS_ERROR", e.message, e)
    }
  }

  private fun startSettingsIntent(intent: Intent) {
    val activity = reactContext.currentActivity
    if (activity != null) {
      activity.startActivity(intent)
    } else {
      intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      reactContext.startActivity(intent)
    }
  }
}
