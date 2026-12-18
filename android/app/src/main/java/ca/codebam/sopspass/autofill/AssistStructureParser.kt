package ca.codebam.sopspass.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi

data class ParsedAssistStructure(
  val webDomain: String?,
  val appPackage: String?,
  val usernameId: AutofillId?,
  val passwordId: AutofillId?,
  val otpId: AutofillId?,
) {
  val fillableIds: Array<AutofillId>
    get() = listOfNotNull(usernameId, passwordId, otpId).distinct().toTypedArray()

  val isFillable: Boolean
    get() = usernameId != null || passwordId != null || otpId != null
}

@RequiresApi(Build.VERSION_CODES.O)
object AssistStructureParser {
  private const val SELF_PACKAGE = "ca.codebam.sopspass"
  private const val MAX_CONTAINER_HINT_LENGTH = 80
  private const val CONTAINER_HINT_PROPAGATION_DEPTH = 3

  private val IGNORED_HTML_INPUT_TYPES = setOf(
    "hidden",
    "submit",
    "button",
    "reset",
    "checkbox",
    "radio",
    "file",
    "image",
    "range",
    "color",
    "date",
    "time",
  )

  private val OTP_HINTS = setOf(
    "2faappotpcode",
    "smsotpcode",
    "one-time-code",
    "onetimecode",
    "otp",
    "totp",
    "2fa",
    "mfa",
  )

  private val PASSWORD_HINTS = setOf(
    View.AUTOFILL_HINT_PASSWORD.lowercase(),
    "newpassword",
    "new-password",
    "current-password",
    "password",
  )

  private val USERNAME_HINTS = setOf(
    View.AUTOFILL_HINT_USERNAME.lowercase(),
    View.AUTOFILL_HINT_EMAIL_ADDRESS.lowercase(),
    "username",
    "email",
    "emailaddress",
    "email-address",
    "login",
  )

  private val OTP_KEYWORDS = listOf(
    "totp",
    "one-time-code",
    "one_time_code",
    "onetimecode",
    "2fa",
    "mfa",
    "otp",
    "verification_code",
    "verificationcode",
    "verify_code",
    "auth_code",
    "authcode",
    "security_code",
    "securitycode",
  )

  private val PASSWORD_KEYWORDS = listOf(
    "password",
    "passwd",
    "passcode",
    "passphrase",
    "pwd",
  )

  private val USERNAME_KEYWORDS = listOf(
    "username",
    "user_name",
    "userid",
    "user_id",
    "user",
    "email",
    "e-mail",
    "login",
    "signin",
    "sign_in",
    "sign-in",
    "sign in",
    "identifier",
    "account",
    "access",
    "card",
    "member",
    "client",
    "easyweb",
  )

  private data class EditableField(
    val autofillId: AutofillId,
    var isPassword: Boolean,
  )

  private class ParseState {
    var webDomain: String? = null
    var usernameId: AutofillId? = null
    var usernameScore: Int = 0
    var passwordId: AutofillId? = null
    var passwordScore: Int = 0
    var otpId: AutofillId? = null
    var otpScore: Int = 0
    val editableFields = ArrayList<EditableField>()
    var lastNonPasswordEditableId: AutofillId? = null
    var precedingEditableBeforePassword: AutofillId? = null
    var focusedEditableId: AutofillId? = null
    var focusedEditableIsPassword: Boolean = false
  }

  fun parse(
    structure: AssistStructure,
    selfPackage: String = SELF_PACKAGE,
    isManualRequest: Boolean = false,
  ): ParsedAssistStructure? {
    val appPackage = structure.activityComponent?.packageName?.takeIf { it.isNotBlank() }
    if (appPackage == selfPackage) {
      return null
    }

    val state = ParseState()
    for (i in 0 until structure.windowNodeCount) {
      val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
      traverse(root, state, emptyList(), 0)
    }

    // Fallback 1: if a password field was found without an explicit username match,
    // use the non-password editable text field immediately preceding it in tree order.
    if (state.passwordId != null && state.usernameId == null) {
      state.usernameId = findPrecedingNonPasswordEditable(state, state.passwordId!!)
        ?: state.precedingEditableBeforePassword?.takeIf {
          it != state.passwordId && it != state.otpId
        }
    }

    // Fallback 2: on explicit manual autofill requests, fall back to the focused editable
    // field so long-press "Autofill" always offers sops-pass in any app.
    if (isManualRequest && state.usernameId == null && state.passwordId == null && state.otpId == null) {
      val focusedId = state.focusedEditableId
      if (focusedId != null) {
        if (state.focusedEditableIsPassword) {
          state.passwordId = focusedId
        } else {
          state.usernameId = focusedId
        }
      }
    }

    val parsed = ParsedAssistStructure(
      webDomain = state.webDomain,
      appPackage = appPackage,
      usernameId = state.usernameId,
      passwordId = state.passwordId,
      otpId = state.otpId,
    )
    return if (parsed.isFillable) parsed else null
  }

  private fun traverse(
    node: AssistStructure.ViewNode,
    state: ParseState,
    inheritedHints: List<String>,
    inheritedDepth: Int,
  ) {
    val domain = node.webDomain?.trim()
    if (state.webDomain == null && !domain.isNullOrEmpty()) {
      state.webDomain = domain
    }

    val activeParentHints = if (inheritedDepth > 0) inheritedHints else emptyList()
    inspectNode(node, state, activeParentHints)

    if (node.childCount <= 0) return

    val ownHints = extractContainerHints(node)
    val childHints: List<String>
    val childDepth: Int
    if (ownHints.isNotEmpty()) {
      val isInputLayout = node.className?.contains("InputLayout", ignoreCase = true) == true
      childHints = if (isInputLayout || activeParentHints.isEmpty()) {
        ownHints
      } else {
        activeParentHints + ownHints
      }
      childDepth = CONTAINER_HINT_PROPAGATION_DEPTH
    } else if (inheritedDepth > 1) {
      childHints = inheritedHints
      childDepth = inheritedDepth - 1
    } else {
      childHints = emptyList()
      childDepth = 0
    }

    for (i in 0 until node.childCount) {
      val child = node.getChildAt(i) ?: continue
      traverse(child, state, childHints, childDepth)
    }
  }

  private fun inspectNode(
    node: AssistStructure.ViewNode,
    state: ParseState,
    parentHints: List<String>,
  ) {
    val autofillId = node.autofillId ?: return
    val hints = node.autofillHints?.map { it.trim().lowercase() }?.filter { it.isNotEmpty() }.orEmpty()
    val htmlTag = node.htmlInfo?.tag?.lowercase()
    val htmlAttrs = extractHtmlAttributes(node)
    val isEditText = node.className?.contains("EditText", ignoreCase = true) == true

    val isHtmlInput = htmlTag == "input"
    val htmlType = htmlAttrs["type"]?.lowercase()
    if (isHtmlInput) {
      if (htmlType != null && htmlType in IGNORED_HTML_INPUT_TYPES) {
        return
      }
    }

    val canAutofill = node.autofillType != View.AUTOFILL_TYPE_NONE ||
      hints.isNotEmpty() ||
      isHtmlInput ||
      isEditText
    if (!canAutofill) return

    val focusBonus = if (node.isFocused) 1 else 0
    val tokens = collectHeuristicTokens(node, htmlAttrs, parentHints)
    val isEditableText = node.autofillType == View.AUTOFILL_TYPE_TEXT || isHtmlInput || isEditText
    val isSearchField = htmlType == "search" || tokens.contains("search")
    val isPasswordInput = isPasswordInputType(node.inputType) || htmlType == "password"

    if (isEditableText && node.isFocused) {
      state.focusedEditableId = autofillId
      state.focusedEditableIsPassword = isPasswordInput
    }

    var trackedEditable: EditableField? = null
    if (isEditableText && !isSearchField) {
      trackedEditable = state.editableFields.firstOrNull { it.autofillId == autofillId }
      if (trackedEditable == null) {
        trackedEditable = EditableField(autofillId, isPasswordInput)
        state.editableFields.add(trackedEditable)
      } else if (isPasswordInput) {
        trackedEditable.isPassword = true
      }
    }

    // 1. Check OTP first so fields like "otp_code" or "2fa" are not misclassified.
    val otpScore = scoreOtp(hints, htmlAttrs, tokens)
    if (otpScore > 0) {
      val total = otpScore * 10 + focusBonus
      if (total > state.otpScore && autofillId != state.passwordId && autofillId != state.usernameId) {
        state.otpId = autofillId
        state.otpScore = total
      }
      return
    }

    // 2. Check Password next.
    val passwordScore = scorePassword(hints, htmlAttrs, node.inputType, tokens)
    if (passwordScore > 0) {
      trackedEditable?.isPassword = true
      val total = passwordScore * 10 + focusBonus
      if (total > state.passwordScore && autofillId != state.otpId && autofillId != state.usernameId) {
        state.passwordId = autofillId
        state.passwordScore = total
        state.precedingEditableBeforePassword = state.lastNonPasswordEditableId?.takeIf {
          it != autofillId
        }
      }
      return
    }

    if (isEditableText && !isSearchField && !isPasswordInput) {
      state.lastNonPasswordEditableId = autofillId
    }

    // 3. Check Username / Email.
    val usernameScore = scoreUsername(hints, htmlAttrs, node.inputType, tokens)
    if (usernameScore > 0) {
      val total = usernameScore * 10 + focusBonus
      if (total > state.usernameScore && autofillId != state.passwordId && autofillId != state.otpId) {
        state.usernameId = autofillId
        state.usernameScore = total
      }
    }
  }

  private fun findPrecedingNonPasswordEditable(
    state: ParseState,
    passwordId: AutofillId,
  ): AutofillId? {
    val pwIdx = state.editableFields.indexOfFirst { it.autofillId == passwordId }
    if (pwIdx <= 0) return null
    for (i in (pwIdx - 1) downTo 0) {
      val candidate = state.editableFields[i]
      if (candidate.autofillId != passwordId &&
        candidate.autofillId != state.otpId &&
        !candidate.isPassword
      ) {
        return candidate.autofillId
      }
    }
    return null
  }

  private fun extractContainerHints(node: AssistStructure.ViewNode): List<String> {
    if (node.childCount <= 0) return emptyList()
    val className = node.className.orEmpty()
    val isEditText = className.contains("EditText", ignoreCase = true)
    val isHtmlInput = node.htmlInfo?.tag?.equals("input", ignoreCase = true) == true
    if (isEditText || isHtmlInput || node.autofillType == View.AUTOFILL_TYPE_TEXT) {
      return emptyList()
    }

    val out = ArrayList<String>(4)
    node.hint?.trim()
      ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
      ?.let { out.add(it.lowercase()) }
    node.contentDescription?.toString()?.trim()
      ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
      ?.let { out.add(it.lowercase()) }
    node.text?.toString()?.trim()
      ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
      ?.let { out.add(it.lowercase()) }
    if (className.contains("InputLayout", ignoreCase = true)) {
      node.idEntry?.trim()
        ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
        ?.let { out.add(it.lowercase()) }
    }
    return out
  }

  private fun extractHtmlAttributes(node: AssistStructure.ViewNode): Map<String, String> {
    val attrs = node.htmlInfo?.attributes ?: return emptyMap()
    val out = HashMap<String, String>(attrs.size)
    for (pair in attrs) {
      val key = pair.first?.lowercase() ?: continue
      val value = pair.second ?: continue
      out[key] = value
    }
    return out
  }

  private fun collectHeuristicTokens(
    node: AssistStructure.ViewNode,
    htmlAttrs: Map<String, String>,
    parentHints: List<String>,
  ): String {
    val parts = ArrayList<String>(6 + parentHints.size)
    node.idEntry?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    node.hint?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    node.contentDescription?.toString()?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    htmlAttrs["name"]?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    htmlAttrs["id"]?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    htmlAttrs["placeholder"]?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    for (hint in parentHints) {
      if (hint.isNotBlank()) parts.add(hint)
    }
    return parts.joinToString(" ")
  }

  private fun scoreOtp(
    hints: List<String>,
    htmlAttrs: Map<String, String>,
    tokens: String,
  ): Int {
    if (hints.any { h -> h in OTP_HINTS || h.contains("otp") || h.contains("2fa") }) return 3
    val autocomplete = htmlAttrs["autocomplete"]?.lowercase().orEmpty()
    if (autocomplete.contains("one-time-code")) return 3
    if (tokens.isNotEmpty() && OTP_KEYWORDS.any { kw -> matchesWordOrSubtoken(tokens, kw) }) {
      return 1
    }
    return 0
  }

  private fun scorePassword(
    hints: List<String>,
    htmlAttrs: Map<String, String>,
    inputType: Int,
    tokens: String,
  ): Int {
    if (hints.any { it in PASSWORD_HINTS }) return 3
    val htmlType = htmlAttrs["type"]?.lowercase()
    val autocomplete = htmlAttrs["autocomplete"]?.lowercase().orEmpty()
    if (htmlType == "password" || autocomplete.contains("current-password") || autocomplete.contains("new-password")) {
      return 3
    }
    if (isPasswordInputType(inputType)) return 2
    if (tokens.isNotEmpty() && PASSWORD_KEYWORDS.any { kw -> tokens.contains(kw) }) return 1
    return 0
  }

  private fun scoreUsername(
    hints: List<String>,
    htmlAttrs: Map<String, String>,
    inputType: Int,
    tokens: String,
  ): Int {
    if (hints.any { it in USERNAME_HINTS }) return 3
    val htmlType = htmlAttrs["type"]?.lowercase()
    val autocomplete = htmlAttrs["autocomplete"]?.lowercase().orEmpty()
    if (htmlType == "email" || autocomplete.contains("username") || autocomplete.contains("email")) {
      return 3
    }
    if (isEmailInputType(inputType)) return 2
    if (htmlType != "search" && tokens.isNotEmpty() && !tokens.contains("search")) {
      if (USERNAME_KEYWORDS.any { kw -> tokens.contains(kw) }) return 1
    }
    return 0
  }

  private fun isPasswordInputType(inputType: Int): Boolean {
    val cls = inputType and InputType.TYPE_MASK_CLASS
    val variation = inputType and InputType.TYPE_MASK_VARIATION
    return when (cls) {
      InputType.TYPE_CLASS_TEXT ->
        variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
          variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
          variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
      InputType.TYPE_CLASS_NUMBER ->
        variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
      else -> false
    }
  }

  private fun isEmailInputType(inputType: Int): Boolean {
    val cls = inputType and InputType.TYPE_MASK_CLASS
    val variation = inputType and InputType.TYPE_MASK_VARIATION
    return cls == InputType.TYPE_CLASS_TEXT && (
      variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
      )
  }

  private fun matchesWordOrSubtoken(haystack: String, keyword: String): Boolean {
    if (keyword.length > 3) return haystack.contains(keyword)
    // For short tokens like "otp", "2fa", "mfa", require non-alpha boundaries so words
    // like "notepad" or "photo" don't falsely trigger OTP detection.
    val regex = Regex("(^|[^a-z])${Regex.escape(keyword)}([^a-z]|$)")
    return regex.containsMatchIn(haystack)
  }
}
