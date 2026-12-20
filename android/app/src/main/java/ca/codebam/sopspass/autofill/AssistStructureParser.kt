package ca.codebam.sopspass.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi
import java.util.ArrayDeque

data class ParsedAssistStructure(
  val webDomain: String?,
  val appPackage: String?,
  val usernameId: AutofillId?,
  val passwordId: AutofillId?,
  val otpId: AutofillId?,
  val webScheme: String? = null,
) {
  val fillableIds: Array<AutofillId>
    get() = listOfNotNull(usernameId, passwordId, otpId).distinct().toTypedArray()

  val isFillable: Boolean
    get() = usernameId != null || passwordId != null || otpId != null
}

/**
 * Android-free view of an AssistStructure node. Keeping the security decisions
 * against this interface makes them unit-testable without Robolectric.
 */
internal interface AssistNodeSnapshot {
  val autofillId: Any?
  val autofillHints: List<String>
  val htmlTag: String?
  val htmlAttributes: Map<String, String>
  val className: String?
  val autofillType: Int
  val inputType: Int
  val isFocused: Boolean
  val visibility: Int
  val webDomain: String?
  val webScheme: String?
  val hint: String?
  val contentDescription: String?
  val text: String?
  val idEntry: String?
  val childCount: Int
  fun childAt(index: Int): AssistNodeSnapshot?
}

internal data class SimpleNodeSnapshot(
  override val autofillId: Any? = null,
  override val autofillHints: List<String> = emptyList(),
  override val htmlTag: String? = null,
  override val htmlAttributes: Map<String, String> = emptyMap(),
  override val className: String? = null,
  override val autofillType: Int = 0,
  override val inputType: Int = 0,
  override val isFocused: Boolean = false,
  override val visibility: Int = 0,
  override val webDomain: String? = null,
  override val webScheme: String? = null,
  override val hint: String? = null,
  override val contentDescription: String? = null,
  override val text: String? = null,
  override val idEntry: String? = null,
  val children: List<AssistNodeSnapshot?> = emptyList(),
) : AssistNodeSnapshot {
  override val childCount: Int
    get() = children.size

  override fun childAt(index: Int): AssistNodeSnapshot? = children.getOrNull(index)
}

internal data class SnapshotParseResult(
  val webDomain: String?,
  val appPackage: String?,
  val usernameId: Any?,
  val passwordId: Any?,
  val otpId: Any?,
  val webScheme: String?,
) {
  val fillableIds: List<Any>
    get() = listOfNotNull(usernameId, passwordId, otpId).distinct()
}

internal object AutofillSnapshotParser {
  internal const val MAX_TRAVERSAL_DEPTH = 128
  internal const val MAX_TRAVERSAL_NODES = 8192

  private const val MAX_CONTAINER_HINT_LENGTH = 80
  private const val CONTAINER_HINT_PROPAGATION_DEPTH = 3

  // View.AUTOFILL_TYPE_* values are stable Android constants. Duplicating the
  // numeric values keeps this core independent of the Android runtime in JVM tests.
  private const val AUTOFILL_TYPE_TEXT = 1
  private const val AUTOFILL_TYPE_TOGGLE = 2
  private const val AUTOFILL_TYPE_LIST = 3
  private const val AUTOFILL_TYPE_DATE = 4
  private const val VISIBILITY_VISIBLE = 0

  private val TEXT_HTML_INPUT_TYPES = setOf(
    "text",
    "email",
    "password",
    "search",
    "tel",
    "url",
    "number",
  )

  private val HIDDEN_CSS_REGEX = Regex(
    "(?:^|;)\\s*(?:display\\s*:\\s*none|visibility\\s*:\\s*(?:hidden|collapse))" +
      "(?:\\s*!important)?\\s*(?:;|$)",
    RegexOption.IGNORE_CASE,
  )

  private val DOMAIN_LABEL_REGEX = Regex(
    "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$",
    RegexOption.IGNORE_CASE,
  )

  private val NON_DOMAIN_EXTENSIONS = setOf(
    "yaml", "yml", "json", "txt", "key", "pem", "asc", "gpg", "pgp",
    "enc", "bak", "old", "pub", "crt", "cer", "p12", "kdbx", "csv", "md",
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
    "password",
    "newpassword",
    "new-password",
    "current-password",
  )

  private val USERNAME_HINTS = setOf(
    "username",
    "emailaddress",
    "email",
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
  )

  private val GENERIC_SECURITY_CODE_KEYWORDS = listOf(
    "security_code",
    "securitycode",
    "security code",
  )

  private val OTP_CONTEXT_KEYWORDS = listOf(
    "totp",
    "otp",
    "2fa",
    "mfa",
    "authenticator",
    "verification",
    "one-time",
    "one_time",
    "onetime",
  )

  private val PAYMENT_CONTEXT_KEYWORDS = listOf(
    "cvv",
    "cvc",
    "csc",
    "credit",
    "debit",
    "billing",
    "checkout",
    "expir",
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

  private val AMBIGUOUS_WORD_KEYWORDS = setOf(
    "pwd",
    "card",
    "member",
    "user",
    "access",
    "account",
    "client",
    "otp",
    "2fa",
    "mfa",
  )

  private val WORD_BOUNDARY_REGEXES: Map<String, Regex> = (
    AMBIGUOUS_WORD_KEYWORDS +
      GENERIC_SECURITY_CODE_KEYWORDS +
      setOf("cvv", "cvc", "csc", "credit", "debit", "billing", "checkout", "search")
    ).associateWith { keyword ->
    Regex("(^|[^a-z])${Regex.escape(keyword)}([^a-z]|$)")
  }

  private data class WebOrigin(
    val domain: String,
    val scheme: String?,
  )

  private data class FieldContext(
    val windowIndex: Int,
    val formId: Int,
    val origin: WebOrigin?,
  )

  private enum class FieldRole {
    NONE,
    OTP,
    PASSWORD,
    USERNAME,
  }

  private data class FieldCandidate(
    val id: Any,
    val context: FieldContext,
    val isFocused: Boolean,
    val isPasswordInput: Boolean,
    val isSearch: Boolean,
    val role: FieldRole,
    val roleScore: Int,
  )

  private data class WorkItem(
    val node: AssistNodeSnapshot,
    val windowIndex: Int,
    val formId: Int,
    val depth: Int,
    val inheritedHints: List<String>,
    val inheritedDepth: Int,
    val ancestorWebOrigin: WebOrigin?,
  )

  private data class OriginResolution(val origin: WebOrigin?)

  fun parse(
    windows: List<AssistNodeSnapshot?>,
    activityPackage: String?,
    selfPackage: String,
    isManualRequest: Boolean,
  ): SnapshotParseResult? {
    val appPackage = activityPackage?.trim()?.takeIf { it.isNotEmpty() }
    if (appPackage != null && appPackage == selfPackage) return null
    if (windows.isEmpty()) return null

    val stack = ArrayDeque<WorkItem>()
    for (windowIndex in windows.indices.reversed()) {
      val root = windows[windowIndex] ?: continue
      stack.addLast(
        WorkItem(
          node = root,
          windowIndex = windowIndex,
          formId = 0,
          depth = 0,
          inheritedHints = emptyList(),
          inheritedDepth = 0,
          ancestorWebOrigin = null,
        ),
      )
    }

    val candidates = ArrayList<FieldCandidate>()
    var visitedNodes = 0
    var nextFormId = 1

    while (!stack.isEmpty()) {
      val item = stack.removeLast()
      if (item.depth > MAX_TRAVERSAL_DEPTH) return null
      visitedNodes += 1
      if (visitedNodes > MAX_TRAVERSAL_NODES) return null

      val node = item.node
      val htmlTag = node.htmlTag?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
      val htmlAttrs = normalizeHtmlAttributes(node.htmlAttributes)
      if (isHidden(node, htmlAttrs)) continue

      val originResolution = resolveOrigin(node, item.ancestorWebOrigin) ?: return null
      val currentOrigin = originResolution.origin
      val currentFormId = if (htmlTag == "form") {
        val id = nextFormId
        nextFormId += 1
        id
      } else {
        item.formId
      }

      inspectNode(
        node = node,
        htmlTag = htmlTag,
        htmlAttrs = htmlAttrs,
        parentHints = if (item.inheritedDepth > 0) item.inheritedHints else emptyList(),
        context = FieldContext(item.windowIndex, currentFormId, currentOrigin),
        candidates = candidates,
      )

      if (node.childCount <= 0) continue
      if (node.childCount > MAX_TRAVERSAL_NODES) return null

      val activeParentHints = if (item.inheritedDepth > 0) item.inheritedHints else emptyList()
      val ownHints = extractContainerHints(node, htmlTag)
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
      } else if (item.inheritedDepth > 1) {
        childHints = item.inheritedHints
        childDepth = item.inheritedDepth - 1
      } else {
        childHints = emptyList()
        childDepth = 0
      }

      for (childIndex in node.childCount - 1 downTo 0) {
        val child = node.childAt(childIndex) ?: continue
        stack.addLast(
          WorkItem(
            node = child,
            windowIndex = item.windowIndex,
            formId = currentFormId,
            depth = item.depth + 1,
            inheritedHints = childHints,
            inheritedDepth = childDepth,
            ancestorWebOrigin = currentOrigin,
          ),
        )
      }
    }

    return selectFields(candidates, appPackage, isManualRequest)
  }

  private fun selectFields(
    candidates: List<FieldCandidate>,
    appPackage: String?,
    isManualRequest: Boolean,
  ): SnapshotParseResult? {
    if (candidates.isEmpty()) return null

    val focused = candidates.lastOrNull { it.isFocused }
    val context = focused?.context ?: run {
      var strongest: FieldCandidate? = null
      var strongestScore = 0
      for (candidate in candidates) {
        if (candidate.role == FieldRole.NONE) continue
        if (candidate.roleScore > strongestScore) {
          strongest = candidate
          strongestScore = candidate.roleScore
        }
      }
      strongest?.context ?: return null
    }

    val scoped = candidates.filter { it.context == context }
    var username = bestForRole(scoped, FieldRole.USERNAME)
    var password = bestForRole(scoped, FieldRole.PASSWORD)
    var otp = bestForRole(scoped, FieldRole.OTP)

    val selectedPassword = password
    if (selectedPassword != null && username == null) {
      val passwordIndex = scoped.indexOfFirst { it.id == selectedPassword.id }
      if (passwordIndex > 0) {
        for (index in passwordIndex - 1 downTo 0) {
          val candidate = scoped[index]
          if (candidate.id != otp?.id &&
            candidate.role != FieldRole.PASSWORD &&
            candidate.role != FieldRole.OTP &&
            !candidate.isPasswordInput &&
            !candidate.isSearch
          ) {
            username = candidate
            break
          }
        }
      }
    }

    if (isManualRequest && username == null && password == null && otp == null) {
      val manual = focused?.takeIf { it.context == context && !it.isSearch }
      if (manual != null) {
        if (manual.isPasswordInput) {
          password = manual
        } else {
          username = manual
        }
      }
    }

    if (username == null && password == null && otp == null) return null
    return SnapshotParseResult(
      webDomain = context.origin?.domain,
      appPackage = appPackage,
      usernameId = username?.id,
      passwordId = password?.id,
      otpId = otp?.id,
      webScheme = context.origin?.scheme,
    )
  }

  private fun bestForRole(candidates: List<FieldCandidate>, role: FieldRole): FieldCandidate? {
    var best: FieldCandidate? = null
    var bestTotal = 0
    for (candidate in candidates) {
      if (candidate.role != role) continue
      val total = candidate.roleScore * 10 + if (candidate.isFocused) 1 else 0
      if (total > bestTotal) {
        best = candidate
        bestTotal = total
      }
    }
    return best
  }

  private fun inspectNode(
    node: AssistNodeSnapshot,
    htmlTag: String?,
    htmlAttrs: Map<String, String>,
    parentHints: List<String>,
    context: FieldContext,
    candidates: MutableList<FieldCandidate>,
  ) {
    val autofillId = node.autofillId ?: return
    val isHtmlInput = htmlTag == "input"
    val htmlType = htmlAttrs["type"]?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
    if (isHtmlInput && htmlType != null && htmlType !in TEXT_HTML_INPUT_TYPES) return

    val isNonTextAutofillType = node.autofillType == AUTOFILL_TYPE_TOGGLE ||
      node.autofillType == AUTOFILL_TYPE_LIST ||
      node.autofillType == AUTOFILL_TYPE_DATE
    if (isNonTextAutofillType) return

    val isEditText = node.className?.contains("EditText", ignoreCase = true) == true
    val isEditableText = node.autofillType == AUTOFILL_TYPE_TEXT || isHtmlInput || isEditText
    if (!isEditableText) return

    val hints = node.autofillHints.map { it.trim().lowercase() }.filter { it.isNotEmpty() }
    val tokens = collectHeuristicTokens(node, htmlAttrs, parentHints)
    val isSearch = htmlType == "search" ||
      matchesWordBoundary(tokens, "search") ||
      hints.any { matchesWordBoundary(it, "search") }

    val otpScore = scoreOtp(hints, htmlAttrs, tokens)
    val passwordScore = scorePassword(hints, htmlAttrs, node.inputType, tokens)
    val usernameScore = if (isSearch) 0 else scoreUsername(hints, htmlAttrs, node.inputType, tokens)

    // Numeric HTML controls are only credential-compatible when explicitly OTP.
    if (isHtmlInput && htmlType == "number" && otpScore == 0) return

    val roleScore = maxOf(otpScore, passwordScore, usernameScore)
    val role = when {
      roleScore == 0 -> FieldRole.NONE
      otpScore == roleScore -> FieldRole.OTP
      passwordScore == roleScore -> FieldRole.PASSWORD
      else -> FieldRole.USERNAME
    }
    val isPasswordInput = isPasswordInputType(node.inputType) || role == FieldRole.PASSWORD

    candidates.add(
      FieldCandidate(
        id = autofillId,
        context = context,
        isFocused = node.isFocused,
        isPasswordInput = isPasswordInput,
        isSearch = isSearch,
        role = role,
        roleScore = roleScore,
      ),
    )
  }

  private fun resolveOrigin(node: AssistNodeSnapshot, ancestor: WebOrigin?): OriginResolution? {
    val rawDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
    val rawScheme = node.webScheme?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }

    if (rawDomain != null) {
      val (parsedScheme, cleanDomain) = splitSchemeAndDomain(rawDomain)
      if (cleanDomain == null || cleanDomain.contains("://")) return null
      if (parsedScheme != null && rawScheme != null && parsedScheme != rawScheme) return null
      val scheme = rawScheme ?: parsedScheme
      if (scheme != null && scheme != "https") return null
      val domain = normalizeWebDomain(cleanDomain) ?: return null
      return OriginResolution(WebOrigin(domain, scheme))
    }

    if (rawScheme != null && ancestor != null) {
      if (rawScheme != "https") return null
      if (ancestor.scheme != null && ancestor.scheme != rawScheme) return null
      return OriginResolution(ancestor.copy(scheme = rawScheme))
    }
    return OriginResolution(ancestor)
  }

  internal fun splitSchemeAndDomain(raw: String): Pair<String?, String?> {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return null to null
    val schemeSep = trimmed.indexOf("://")
    if (schemeSep == 0) return null to null
    if (schemeSep < 0) return null to trimmed

    val scheme = trimmed.substring(0, schemeSep).lowercase().takeIf { it.isNotEmpty() }
      ?: return null to null
    val rest = trimmed.substring(schemeSep + 3).trim().takeIf { it.isNotEmpty() }
      ?: return null to null
    return scheme to rest
  }

  internal fun normalizeWebDomain(raw: String): String? {
    var value = raw.trim().lowercase()
    if (value.isEmpty()) return null

    val schemeIndex = value.indexOf("://")
    if (schemeIndex >= 0) value = value.substring(schemeIndex + 3)

    val cutIndex = value.indexOfFirst { it == '/' || it == '?' || it == '#' || it == '\\' }
    if (cutIndex >= 0) value = value.substring(0, cutIndex)

    val atIndex = value.lastIndexOf('@')
    if (atIndex >= 0) value = value.substring(atIndex + 1)

    val colonIndex = value.lastIndexOf(':')
    if (colonIndex >= 0 && !value.contains(']')) value = value.substring(0, colonIndex)

    value = value.trim('.')
    if (value.startsWith("www.")) value = value.substring(4)
    if (value.isEmpty() || value.contains('@') || value.contains(' ') || !DOMAIN_LABEL_REGEX.matches(value)) {
      return null
    }
    val tld = value.substringAfterLast('.')
    if (tld.length < 2 || tld.any { it !in 'a'..'z' } || tld in NON_DOMAIN_EXTENSIONS) return null
    return value
  }

  private fun normalizeHtmlAttributes(attributes: Map<String, String>): Map<String, String> {
    if (attributes.isEmpty()) return emptyMap()
    val out = LinkedHashMap<String, String>(attributes.size)
    for ((rawKey, value) in attributes) {
      val key = rawKey.trim().lowercase()
      if (key.isNotEmpty()) out[key] = value
    }
    return out
  }

  private fun isHidden(node: AssistNodeSnapshot, htmlAttrs: Map<String, String>): Boolean {
    if (node.visibility != VISIBILITY_VISIBLE) return true
    if (htmlAttrs.containsKey("hidden")) return true
    val style = htmlAttrs["style"] ?: return false
    return HIDDEN_CSS_REGEX.containsMatchIn(style)
  }

  private fun extractContainerHints(node: AssistNodeSnapshot, htmlTag: String?): List<String> {
    if (node.childCount <= 0) return emptyList()
    val className = node.className.orEmpty()
    val isEditText = className.contains("EditText", ignoreCase = true)
    if (isEditText || htmlTag == "input" || node.autofillType == AUTOFILL_TYPE_TEXT) {
      return emptyList()
    }

    val out = ArrayList<String>(4)
    node.hint?.trim()
      ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
      ?.let { out.add(it.lowercase()) }
    node.contentDescription?.trim()
      ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
      ?.let { out.add(it.lowercase()) }
    node.text?.trim()
      ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
      ?.let { out.add(it.lowercase()) }
    if (className.contains("InputLayout", ignoreCase = true)) {
      node.idEntry?.trim()
        ?.takeIf { it.isNotEmpty() && it.length <= MAX_CONTAINER_HINT_LENGTH }
        ?.let { out.add(it.lowercase()) }
    }
    return out
  }

  private fun collectHeuristicTokens(
    node: AssistNodeSnapshot,
    htmlAttrs: Map<String, String>,
    parentHints: List<String>,
  ): String {
    val parts = ArrayList<String>(6 + parentHints.size)
    node.idEntry?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    node.hint?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
    node.contentDescription?.takeIf { it.isNotBlank() }?.let { parts.add(it.lowercase()) }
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
    if (hints.any { hint ->
        hint in OTP_HINTS ||
          matchesWordBoundary(hint, "otp") ||
          matchesWordBoundary(hint, "2fa") ||
          matchesWordBoundary(hint, "mfa")
      }
    ) {
      return 3
    }
    val autocomplete = htmlAttrs["autocomplete"]?.lowercase().orEmpty()
    if (autocomplete.contains("one-time-code")) return 3
    if (tokens.isNotEmpty() && !hasCreditCardAutocomplete(autocomplete)) {
      if (OTP_KEYWORDS.any { keyword -> matchesKeyword(tokens, keyword) }) return 1
      if (GENERIC_SECURITY_CODE_KEYWORDS.any { keyword -> matchesWordBoundary(tokens, keyword) } &&
        !hasPaymentContext(autocomplete, tokens) &&
        OTP_CONTEXT_KEYWORDS.any { keyword -> matchesKeyword(tokens, keyword) }
      ) {
        return 1
      }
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
    if (tokens.isNotEmpty() && PASSWORD_KEYWORDS.any { keyword -> matchesKeyword(tokens, keyword) }) return 1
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
    if (htmlType == "email" || autocomplete.contains("username") || autocomplete.contains("email")) return 3
    if (isEmailInputType(inputType)) return 2
    if (htmlType != "search" && tokens.isNotEmpty() && !matchesWordBoundary(tokens, "search")) {
      val paymentContext = hasPaymentContext(autocomplete, tokens)
      if (USERNAME_KEYWORDS.any { keyword ->
          if (keyword == "card" && paymentContext) false else matchesKeyword(tokens, keyword)
        }
      ) {
        return 1
      }
    }
    return 0
  }

  internal fun isPasswordInputType(inputType: Int): Boolean {
    val cls = inputType and InputType.TYPE_MASK_CLASS
    val variation = inputType and InputType.TYPE_MASK_VARIATION
    return when (cls) {
      InputType.TYPE_CLASS_TEXT ->
        variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
          variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
          variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
      InputType.TYPE_CLASS_NUMBER -> variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
      else -> false
    }
  }

  internal fun isEmailInputType(inputType: Int): Boolean {
    val cls = inputType and InputType.TYPE_MASK_CLASS
    val variation = inputType and InputType.TYPE_MASK_VARIATION
    return cls == InputType.TYPE_CLASS_TEXT && (
      variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
      )
  }

  internal fun hasPaymentContext(autocomplete: String, tokens: String): Boolean {
    if (hasCreditCardAutocomplete(autocomplete)) return true
    return PAYMENT_CONTEXT_KEYWORDS.any { keyword ->
      if (keyword == "expir") tokens.contains(keyword) else matchesWordBoundary(tokens, keyword)
    }
  }

  private fun hasCreditCardAutocomplete(autocomplete: String): Boolean =
    autocomplete.split(Regex("\\s+")).any { it.startsWith("cc-") }

  private fun matchesKeyword(haystack: String, keyword: String): Boolean {
    if (keyword.length <= 3 || keyword in AMBIGUOUS_WORD_KEYWORDS) {
      return matchesWordBoundary(haystack, keyword)
    }
    return haystack.contains(keyword)
  }

  internal fun matchesWordBoundary(haystack: String, keyword: String): Boolean {
    val regex = WORD_BOUNDARY_REGEXES[keyword]
      ?: Regex("(^|[^a-z])${Regex.escape(keyword)}([^a-z]|$)")
    return regex.containsMatchIn(haystack)
  }
}

@RequiresApi(Build.VERSION_CODES.O)
object AssistStructureParser {
  private const val SELF_PACKAGE = "ca.codebam.sopspass"

  private class AndroidNodeSnapshot(
    private val node: AssistStructure.ViewNode,
  ) : AssistNodeSnapshot {
    override val autofillId: Any?
      get() = node.autofillId
    override val autofillHints: List<String>
      get() = node.autofillHints?.toList().orEmpty()
    override val htmlTag: String?
      get() = node.htmlInfo?.tag
    override val htmlAttributes: Map<String, String>
      get() {
        val attrs = node.htmlInfo?.attributes ?: return emptyMap()
        val out = LinkedHashMap<String, String>(attrs.size)
        for (pair in attrs) {
          val key = pair.first?.lowercase() ?: continue
          // Boolean HTML attributes such as `hidden` may have no value.
          out[key] = pair.second.orEmpty()
        }
        return out
      }
    override val className: String?
      get() = node.className
    override val autofillType: Int
      get() = node.autofillType
    override val inputType: Int
      get() = node.inputType
    override val isFocused: Boolean
      get() = node.isFocused
    override val visibility: Int
      get() = node.visibility
    override val webDomain: String?
      get() = node.webDomain
    override val webScheme: String?
      get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null
    override val hint: String?
      get() = node.hint
    override val contentDescription: String?
      get() = node.contentDescription?.toString()
    override val text: String?
      get() = node.text?.toString()
    override val idEntry: String?
      get() = node.idEntry
    override val childCount: Int
      get() = node.childCount

    override fun childAt(index: Int): AssistNodeSnapshot? =
      node.getChildAt(index)?.let(::AndroidNodeSnapshot)
  }

  fun parse(
    structure: AssistStructure,
    selfPackage: String = SELF_PACKAGE,
    isManualRequest: Boolean = false,
  ): ParsedAssistStructure? {
    val windows = ArrayList<AssistNodeSnapshot?>(structure.windowNodeCount)
    for (index in 0 until structure.windowNodeCount) {
      windows.add(structure.getWindowNodeAt(index).rootViewNode?.let(::AndroidNodeSnapshot))
    }

    val parsed = AutofillSnapshotParser.parse(
      windows = windows,
      activityPackage = structure.activityComponent?.packageName,
      selfPackage = selfPackage,
      isManualRequest = isManualRequest,
    ) ?: return null

    return ParsedAssistStructure(
      webDomain = parsed.webDomain,
      appPackage = parsed.appPackage,
      usernameId = parsed.usernameId as? AutofillId,
      passwordId = parsed.passwordId as? AutofillId,
      otpId = parsed.otpId as? AutofillId,
      webScheme = parsed.webScheme,
    ).takeIf { it.isFillable }
  }
}
