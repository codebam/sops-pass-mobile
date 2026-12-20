package ca.codebam.sopspass.autofill

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.graphics.BlendMode
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import ca.codebam.sopspass.R
import java.util.concurrent.atomic.AtomicInteger

@RequiresApi(Build.VERSION_CODES.O)
class SopsPassAutofillService : AutofillService() {

  override fun onFillRequest(
    request: FillRequest,
    cancellationSignal: CancellationSignal,
    callback: FillCallback,
  ) {
    if (cancellationSignal.isCanceled) {
      callback.onSuccess(null)
      return
    }

    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onSuccess(null)
      return
    }

    val isManualRequest = (request.flags and FillRequest.FLAG_MANUAL_REQUEST) != 0
    val parsed = AssistStructureParser.parse(
      structure = structure,
      selfPackage = packageName,
      isManualRequest = isManualRequest,
    )
    if (parsed == null || !parsed.isFillable) {
      callback.onSuccess(null)
      return
    }

    val fillableIds = parsed.fillableIds
    if (fillableIds.isEmpty()) {
      callback.onSuccess(null)
      return
    }

    val authIntent = Intent(this, AutofillActivity::class.java).apply {
      putExtra(AutofillActivity.EXTRA_WEB_DOMAIN, parsed.webDomain)
      putExtra(AutofillActivity.EXTRA_WEB_SCHEME, parsed.webScheme)
      putExtra(AutofillActivity.EXTRA_APP_PACKAGE, parsed.appPackage)
      putExtra(AutofillActivity.EXTRA_USERNAME_ID, parsed.usernameId)
      putExtra(AutofillActivity.EXTRA_PASSWORD_ID, parsed.passwordId)
      putExtra(AutofillActivity.EXTRA_OTP_ID, parsed.otpId)
    }

    val requestCode = requestCodeCounter.incrementAndGet()
    val pendingIntentFlags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    val authPendingIntent = PendingIntent.getActivity(
      this,
      requestCode,
      authIntent,
      pendingIntentFlags,
    )

    val title = "Unlock sops-pass"
    val subtitle = parsed.webDomain ?: parsed.appPackage ?: "Autofill with sops-pass"

    val presentation = RemoteViews(packageName, R.layout.autofill_suggestion).apply {
      setTextViewText(R.id.autofill_title, title)
      setTextViewText(R.id.autofill_subtitle, subtitle)
    }

    val responseBuilder = FillResponse.Builder()
    val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      buildInlinePresentation(request, title, subtitle, authPendingIntent)
    } else {
      null
    }

    // Use dataset-level authentication so AutofillActivity's returned Dataset in
    // EXTRA_AUTHENTICATION_RESULT is accepted and applied by the Android Autofill framework.
    val datasetBuilder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val presentations = Presentations.Builder()
        .setMenuPresentation(presentation)
        .apply {
          if (inlinePresentation != null) {
            setInlinePresentation(inlinePresentation)
          }
        }
        .build()
      Dataset.Builder(presentations).apply {
        for (id in fillableIds) {
          setField(id, Field.Builder().build())
        }
      }
    } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      @Suppress("DEPRECATION")
      Dataset.Builder(presentation).apply {
        for (id in fillableIds) {
          if (inlinePresentation != null) {
            setValue(id, null, presentation, inlinePresentation)
          } else {
            setValue(id, null, presentation)
          }
        }
      }
    } else {
      @Suppress("DEPRECATION")
      Dataset.Builder(presentation).apply {
        for (id in fillableIds) {
          setValue(id, null, presentation)
        }
      }
    }

    datasetBuilder.setAuthentication(authPendingIntent.intentSender)
    responseBuilder.addDataset(datasetBuilder.build())

    callback.onSuccess(responseBuilder.build())
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    // Vault is read-only GitHub-synced SOPS; acknowledge cleanly.
    callback.onSuccess()
  }

  @RequiresApi(Build.VERSION_CODES.R)
  @SuppressLint("RestrictedApi")
  private fun buildInlinePresentation(
    request: FillRequest,
    title: String,
    subtitle: String,
    attributionIntent: PendingIntent,
  ): InlinePresentation? {
    val inlineRequest = request.inlineSuggestionsRequest ?: return null
    val spec = inlineRequest.inlinePresentationSpecs.firstOrNull() ?: return null
    val versions = UiVersions.getVersions(spec.style)
    if (!versions.contains(UiVersions.INLINE_UI_VERSION_1)) {
      return null
    }
    return try {
      val icon = Icon.createWithResource(this, R.mipmap.ic_launcher).apply {
        setTintBlendMode(BlendMode.DST)
      }
      val content = InlineSuggestionUi.newContentBuilder(attributionIntent)
        .setTitle(title)
        .setSubtitle(subtitle)
        .setStartIcon(icon)
        .build()
      InlinePresentation(content.slice, spec, false)
    } catch (_: Throwable) {
      null
    }
  }

  companion object {
    private val requestCodeCounter = AtomicInteger(1000)
  }
}
