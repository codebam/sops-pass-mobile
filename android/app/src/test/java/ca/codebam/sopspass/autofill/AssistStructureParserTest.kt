package ca.codebam.sopspass.autofill

import android.text.InputType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AssistStructureParserTest {
  private fun node(
    id: String? = null,
    hints: List<String> = emptyList(),
    htmlTag: String? = null,
    htmlAttrs: Map<String, String> = emptyMap(),
    className: String? = null,
    autofillType: Int = 0,
    inputType: Int = 0,
    focused: Boolean = false,
    visibility: Int = 0,
    webDomain: String? = null,
    webScheme: String? = null,
    hint: String? = null,
    contentDescription: String? = null,
    text: String? = null,
    idEntry: String? = null,
    children: List<AssistNodeSnapshot?> = emptyList(),
  ): SimpleNodeSnapshot = SimpleNodeSnapshot(
    autofillId = id,
    autofillHints = hints,
    htmlTag = htmlTag,
    htmlAttributes = htmlAttrs,
    className = className,
    autofillType = autofillType,
    inputType = inputType,
    isFocused = focused,
    visibility = visibility,
    webDomain = webDomain,
    webScheme = webScheme,
    hint = hint,
    contentDescription = contentDescription,
    text = text,
    idEntry = idEntry,
    children = children,
  )

  private fun htmlInput(
    id: String,
    type: String = "text",
    attrs: Map<String, String> = emptyMap(),
    focused: Boolean = false,
    webDomain: String? = null,
    webScheme: String? = null,
  ) = node(
    id = id,
    htmlTag = "input",
    htmlAttrs = mapOf("type" to type) + attrs,
    autofillType = 1,
    focused = focused,
    webDomain = webDomain,
    webScheme = webScheme,
  )

  private fun nativeInput(
    id: String,
    hints: List<String> = emptyList(),
    idEntry: String? = null,
    inputType: Int = 0,
    focused: Boolean = false,
    visibility: Int = 0,
  ) = node(
    id = id,
    hints = hints,
    idEntry = idEntry,
    className = "android.widget.EditText",
    autofillType = 1,
    inputType = inputType,
    focused = focused,
    visibility = visibility,
  )

  private fun webRoot(
    vararg children: AssistNodeSnapshot?,
    domain: String = "bank.com",
    scheme: String? = "https",
  ) = node(webDomain = domain, webScheme = scheme, children = children.toList())

  private fun form(vararg children: AssistNodeSnapshot?) =
    node(htmlTag = "form", children = children.toList())

  private fun parse(
    roots: List<AssistNodeSnapshot?>,
    appPackage: String? = "com.android.chrome",
    selfPackage: String = "ca.codebam.sopspass",
    manual: Boolean = false,
  ) = AutofillSnapshotParser.parse(
    windows = roots,
    activityPackage = appPackage,
    selfPackage = selfPackage,
    isManualRequest = manual,
  )

  private fun parsed(root: AssistNodeSnapshot?) = requireNotNull(parse(listOf(root)))

  @Test
  fun nullEmptyAndPositiveControls_remainSafe() {
    assertNull(parse(emptyList()))
    assertNull(parse(listOf(null)))
    assertNull(parsedOrNull(node(htmlTag = "input", htmlAttrs = mapOf("type" to "hidden"))))
    assertNull(parse(listOf(webRoot(nativeInput("U"))), appPackage = "ca.codebam.sopspass"))

    val missingMetadata = parsed(
      webRoot(
        htmlInput("U", attrs = mapOf("autocomplete" to "username")),
      ),
    )
    assertEquals("U", missingMetadata.usernameId)

    val manual = requireNotNull(parse(listOf(webRoot(nativeInput("U", focused = true))), manual = true))
    assertEquals("U", manual.usernameId)
    val manualPassword = requireNotNull(
      parse(
        listOf(
          webRoot(
            nativeInput(
              "P",
              inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
              focused = true,
            ),
          ),
        ),
        manual = true,
      ),
    )
    assertEquals("P", manualPassword.passwordId)

    val hiddenType = node(
      id = "H",
      htmlTag = "input",
      htmlAttrs = mapOf("type" to "HIDDEN", "autocomplete" to "username"),
      autofillType = 1,
    )
    assertNull(parse(listOf(webRoot(hiddenType))))
  }

  private fun parsedOrNull(root: AssistNodeSnapshot?) = parse(listOf(root))

  @Test
  fun splitSchemeAndDomain_andPureHelpers_coverAuditControls() {
    assertEquals("https" to "BANK.COM.:443/login", AutofillSnapshotParser.splitSchemeAndDomain(" HTTPS://BANK.COM.:443/login "))
    assertEquals(null to "BANK.COM.", AutofillSnapshotParser.splitSchemeAndDomain("BANK.COM."))
    assertEquals(null to null, AutofillSnapshotParser.splitSchemeAndDomain("https://"))
    assertEquals(null to null, AutofillSnapshotParser.splitSchemeAndDomain("://bank.com"))

    assertTrue(AutofillSnapshotParser.isPasswordInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD))
    assertTrue(AutofillSnapshotParser.isPasswordInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD))
    assertTrue(AutofillSnapshotParser.isPasswordInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD))
    assertTrue(AutofillSnapshotParser.isPasswordInputType(InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD))
    assertFalse(AutofillSnapshotParser.isPasswordInputType(InputType.TYPE_CLASS_TEXT))
    assertTrue(AutofillSnapshotParser.isEmailInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS))
    assertTrue(AutofillSnapshotParser.isEmailInputType(InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS))
    assertFalse(AutofillSnapshotParser.isEmailInputType(InputType.TYPE_CLASS_TEXT))
    assertTrue(AutofillSnapshotParser.hasPaymentContext("section-x cc-csc", ""))
    assertTrue(AutofillSnapshotParser.matchesWordBoundary("research_account", "account"))
  }

  @Test
  fun paymentSecurityCode_isNotCredentialOrOtp() {
    val root = webRoot(
      htmlInput(
        "C",
        attrs = mapOf("autocomplete" to "section-x cc-csc", "name" to "security_code"),
      ),
    )
    assertNull(parse(listOf(root)))
  }

  @Test
  fun focusedBankUsername_evilPassword_neverReceivesBankPassword() {
    val parsed = parsed(
      node(
        children = listOf(
          htmlInput(
            "P",
            type = "password",
            attrs = mapOf("autocomplete" to "current-password"),
            webDomain = "evil.com",
            webScheme = "https",
          ),
          htmlInput(
            "U",
            type = "email",
            attrs = mapOf("autocomplete" to "username"),
            focused = true,
            webDomain = "bank.com",
            webScheme = "https",
          ),
        ),
      ),
    )

    assertEquals("bank.com", parsed.webDomain)
    assertEquals("https", parsed.webScheme)
    assertEquals("U", parsed.usernameId)
    assertNull(parsed.passwordId)
    assertNull(parsed.otpId)
    assertFalse(parsed.fillableIds.contains("P"))
  }

  @Test
  fun focusedBankUsername_evilOtp_neverReceivesBankOtp() {
    val parsed = parsed(
      node(
        children = listOf(
          htmlInput(
            "U",
            attrs = mapOf("autocomplete" to "username"),
            focused = true,
            webDomain = "bank.com",
            webScheme = "https",
          ),
          htmlInput(
            "O",
            attrs = mapOf("autocomplete" to "one-time-code"),
            webDomain = "evil.com",
            webScheme = "https",
          ),
        ),
      ),
    )

    assertEquals("U", parsed.usernameId)
    assertNull(parsed.otpId)
    assertFalse(parsed.fillableIds.contains("O"))
  }

  @Test
  fun multiWindowCandidates_cannotMixOrigins() {
    val parsed = requireNotNull(
      parse(
        listOf(
          webRoot(htmlInput("P", type = "password"), domain = "evil.com"),
          webRoot(
            htmlInput("U", attrs = mapOf("autocomplete" to "username"), focused = true),
            domain = "bank.com",
          ),
        ),
      ),
    )

    assertEquals("bank.com", parsed.webDomain)
    assertEquals("U", parsed.usernameId)
    assertNull(parsed.passwordId)
  }

  @Test
  fun httpOrigin_doesNotSilentlyMatchHttpsEntry() {
    val root = webRoot(htmlInput("P", type = "password"), domain = "http://bank.com", scheme = "http")
    assertNull(parse(listOf(root)))
  }

  @Test
  fun contentScheme_isNotHttpsCredentialOrigin() {
    for (scheme in listOf("content", "file", "custom")) {
      val root = webRoot(
        htmlInput("P", type = "password"),
        domain = "$scheme://bank.com",
        scheme = scheme,
      )
      assertNull(parse(listOf(root)))
    }
  }

  @Test
  fun conflictingSchemeMetadata_failsClosed() {
    val root = webRoot(htmlInput("P", type = "password"), domain = "https://bank.com", scheme = "http")
    assertNull(parse(listOf(root)))
  }

  @Test
  fun casePortPathCharacterization_preservesHttpsHost() {
    val parsed = parsed(
      webRoot(
        htmlInput("P", type = "password"),
        domain = "HTTPS://BANK.COM.:443/login",
        scheme = "https",
      ),
    )
    assertEquals("bank.com", parsed.webDomain)
    assertEquals("https", parsed.webScheme)
    assertEquals("P", parsed.passwordId)
  }

  @Test
  fun explicitPassword_beatsInheritedOtpToken() {
    val parsed = parsed(
      webRoot(
        node(
          hint = "OTP verification",
          children = listOf(
            htmlInput(
              "P",
              type = "password",
              attrs = mapOf("autocomplete" to "current-password", "name" to "password"),
            ),
          ),
        ),
      ),
    )
    assertEquals("P", parsed.passwordId)
    assertNull(parsed.otpId)
    assertNull(parsed.usernameId)
  }

  @Test
  fun explicitUsername_beatsPasswordlessSubstring() {
    val parsed = parsed(
      webRoot(
        htmlInput(
          "U",
          type = "email",
          attrs = mapOf("autocomplete" to "username", "name" to "passwordless_email"),
        ),
      ),
    )
    assertEquals("U", parsed.usernameId)
    assertNull(parsed.passwordId)
  }

  @Test
  fun explicitOneTimeCode_staysOtp() {
    val parsed = parsed(
      webRoot(htmlInput("O", attrs = mapOf("autocomplete" to "one-time-code", "name" to "otp"))),
    )
    assertEquals("O", parsed.otpId)
    assertNull(parsed.passwordId)
  }

  @Test
  fun booleanHiddenPassword_isSkipped() {
    val hidden = htmlInput(
      "H",
      type = "password",
      attrs = mapOf("hidden" to "", "autocomplete" to "current-password"),
    )
    val visible = htmlInput("V", type = "password", attrs = mapOf("autocomplete" to "current-password"))
    val parsed = parsed(webRoot(hidden, visible))
    assertEquals("V", parsed.passwordId)
    assertFalse(parsed.fillableIds.contains("H"))
  }

  @Test
  fun cssHiddenPassword_isSkipped() {
    val hidden = htmlInput(
      "H",
      type = "password",
      attrs = mapOf("style" to "color: red; display: none !important", "autocomplete" to "current-password"),
    )
    val visible = htmlInput("V", type = "password", attrs = mapOf("autocomplete" to "current-password"))
    assertEquals("V", parsed(webRoot(hidden, visible)).passwordId)
  }

  @Test
  fun hiddenUsername_cannotBeatVisibleLogin() {
    val parsed = parsed(
      webRoot(
        htmlInput("H", attrs = mapOf("hidden" to "", "autocomplete" to "username")),
        htmlInput("V", attrs = mapOf("name" to "login")),
        htmlInput("P", type = "password"),
      ),
    )
    assertEquals("V", parsed.usernameId)
    assertEquals("P", parsed.passwordId)
    assertFalse(parsed.fillableIds.contains("H"))
  }

  @Test
  fun nativeInvisibleField_isSkipped() {
    for (hiddenVisibility in listOf(4, 8)) {
      val parsed = parsed(
        webRoot(
          nativeInput("H", hints = listOf("password"), visibility = hiddenVisibility),
          nativeInput("V", hints = listOf("password"), visibility = 0),
        ),
      )
      assertEquals("V", parsed.passwordId)
      assertFalse(parsed.fillableIds.contains("H"))
    }
  }

  @Test
  fun crossFormNote_isNotImplicitUsername() {
    val parsed = parsed(
      webRoot(
        form(htmlInput("N", attrs = mapOf("name" to "note"))),
        form(htmlInput("P", type = "password", attrs = mapOf("autocomplete" to "current-password"))),
      ),
    )
    assertEquals("P", parsed.passwordId)
    assertNull(parsed.usernameId)
  }

  @Test
  fun sameFormPrecedingField_remainsImplicitUsername() {
    val parsed = parsed(
      webRoot(
        form(
          htmlInput("U", attrs = mapOf("name" to "note")),
          htmlInput("P", type = "password", attrs = mapOf("autocomplete" to "current-password")),
        ),
      ),
    )
    assertEquals("U", parsed.usernameId)
    assertEquals("P", parsed.passwordId)
  }

  @Test
  fun crossOriginPrecedingField_isNotImplicitUsername() {
    val parsed = parsed(
      node(
        children = listOf(
          htmlInput("N", attrs = mapOf("name" to "note"), webDomain = "evil.com", webScheme = "https"),
          htmlInput("P", type = "password", webDomain = "bank.com", webScheme = "https"),
        ),
      ),
    )
    assertEquals("P", parsed.passwordId)
    assertNull(parsed.usernameId)
  }

  @Test
  fun hiddenPrecedingField_isNotImplicitUsername() {
    val parsed = parsed(
      webRoot(
        htmlInput("N", attrs = mapOf("name" to "note", "hidden" to "")),
        htmlInput("P", type = "password"),
      ),
    )
    assertEquals("P", parsed.passwordId)
    assertNull(parsed.usernameId)
  }

  @Test
  fun invalidBrowserDomain_doesNotFallBackToChromePackage() {
    for (domain in listOf("not-a-domain", "https://***")) {
      assertNull(parse(listOf(webRoot(htmlInput("P", type = "password"), domain = domain))))
    }
  }

  @Test
  fun unicodeNormalizationFailure_failsClosed() {
    val root = webRoot(htmlInput("P", type = "password"), domain = "https://пример.испытание")
    assertNull(parse(listOf(root)))
  }

  @Test
  fun researchAccount_isUsernameNotSearch() {
    val parsed = parsed(
      webRoot(
        nativeInput("R", idEntry = "research_account"),
        htmlInput("P", type = "password"),
      ),
    )
    assertEquals("R", parsed.usernameId)
    assertEquals("P", parsed.passwordId)
  }

  @Test
  fun actualSearchField_staysExcluded() {
    val parsed = parsed(
      webRoot(
        htmlInput("S", type = "search", attrs = mapOf("name" to "search_query")),
        htmlInput("P", type = "password"),
      ),
    )
    assertEquals("P", parsed.passwordId)
    assertNull(parsed.usernameId)
  }

  @Test
  fun nonTextHtmlInputTypes_areRejected() {
    for (type in listOf("month", "week", "datetime-local")) {
      val parsed = parse(
        listOf(webRoot(htmlInput("D", type = type, attrs = mapOf("autocomplete" to "username", "name" to "login")))),
      )
      assertNull(type, parsed)
    }
  }

  @Test
  fun numericOtp_remainsAccepted() {
    val parsed = parsed(
      webRoot(htmlInput("O", type = "number", attrs = mapOf("autocomplete" to "one-time-code"))),
    )
    assertEquals("O", parsed.otpId)
  }

  @Test
  fun deepTree_doesNotCrashParser() {
    var root: AssistNodeSnapshot = htmlInput("P", type = "password")
    repeat(AutofillSnapshotParser.MAX_TRAVERSAL_DEPTH + 1) {
      root = node(className = "android.widget.FrameLayout", children = listOf(root))
    }
    assertNull(parse(listOf(root)))
  }

  @Test
  fun nodeBudget_failsClosed() {
    val children = List(AutofillSnapshotParser.MAX_TRAVERSAL_NODES) { index ->
      htmlInput("P$index", type = "password")
    }
    assertNull(parse(listOf(node(children = children))))
  }
}
