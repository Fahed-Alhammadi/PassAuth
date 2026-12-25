package io.passauth.app.autofill

import android.text.InputType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FieldClassifierTest {
    private val text = InputType.TYPE_CLASS_TEXT
    private val password = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
    private val email = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS
    private val number = InputType.TYPE_CLASS_NUMBER

    private fun native(id: String, inputType: Int = text, hints: List<String> = emptyList(), entry: String? = null, hint: String? = null) =
        FieldInfo(id, autofillHints = hints, inputType = inputType, idEntry = entry, hint = hint)

    private fun web(id: String, vararg attrs: Pair<String, String>) = FieldInfo(id, htmlTag = "input", htmlAttrs = mapOf(*attrs))

    @Test
    fun autofillHintsWin() {
        assertEquals(FieldKind.Password, FieldClassifier.classify(native("p", text, listOf("password"))))
        assertEquals(FieldKind.Password, FieldClassifier.classify(native("p", text, listOf("newPassword"))))
        assertEquals(FieldKind.Username, FieldClassifier.classify(native("u", text, listOf("emailAddress"))))
        assertEquals(FieldKind.Username, FieldClassifier.classify(native("u", text, listOf("username"))))
        assertEquals(FieldKind.Otp, FieldClassifier.classify(native("o", number, listOf("smsOTPCode"))))
        // A field marked as something else is never a login field, whatever its id says.
        assertEquals(FieldKind.Other, FieldClassifier.classify(native("c", text, listOf("creditCardNumber"), entry = "login_card")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(native("z", text, listOf("postalCode"))))
    }

    @Test
    fun inputTypesAndIds() {
        assertEquals(FieldKind.Password, FieldClassifier.classify(native("p", password)))
        assertEquals(FieldKind.Password, FieldClassifier.classify(native("p", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)))
        assertEquals(FieldKind.Password, FieldClassifier.classify(native("p", InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)))
        assertEquals(FieldKind.Username, FieldClassifier.classify(native("e", email)))
        assertEquals(FieldKind.Username, FieldClassifier.classify(native("u", text, entry = "et_username")))
        assertEquals(FieldKind.Username, FieldClassifier.classify(native("u", text, hint = "Email or phone")))
        assertEquals(FieldKind.Otp, FieldClassifier.classify(native("o", number, hint = "Verification code")))
        assertEquals(FieldKind.Otp, FieldClassifier.classify(native("o", password, entry = "otp_input")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(native("s", text, entry = "search_user")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(native("m", text or InputType.TYPE_TEXT_FLAG_MULTI_LINE, entry = "user_bio")))
    }

    @Test
    fun htmlAttributes() {
        assertEquals(FieldKind.Password, FieldClassifier.classify(web("p", "type" to "password", "name" to "pw")))
        assertEquals(FieldKind.Username, FieldClassifier.classify(web("u", "type" to "email")))
        assertEquals(FieldKind.Username, FieldClassifier.classify(web("u", "type" to "text", "name" to "login")))
        assertEquals(FieldKind.Username, FieldClassifier.classify(web("u", "type" to "text", "autocomplete" to "username")))
        assertEquals(FieldKind.Otp, FieldClassifier.classify(web("o", "type" to "text", "autocomplete" to "one-time-code")))
        assertEquals(FieldKind.Otp, FieldClassifier.classify(web("o", "type" to "tel", "name" to "totp")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(web("q", "type" to "search", "name" to "q")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(web("q", "type" to "text", "name" to "search_users")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(web("h", "type" to "hidden", "name" to "user")))
        assertEquals(FieldKind.Other, FieldClassifier.classify(FieldInfo("t", htmlTag = "textarea", htmlAttrs = mapOf("name" to "user"))))
    }

    @Test
    fun usernameIsTheClosestTextFieldBeforeThePassword() {
        val form = FieldClassifier.parse(
            listOf(native("search", text, entry = "search"), native("first", text), native("second", text), native("pw", password)),
        )
        assertEquals("second", form.username?.id)
        assertEquals(listOf("pw"), form.passwords.map { it.id })
        assertEquals(listOf("second", "pw"), form.fillIds)
    }

    @Test
    fun explicitUsernameWins() {
        val form = FieldClassifier.parse(listOf(web("e", "type" to "email", "name" to "email"), web("x", "type" to "text", "name" to "nickname"), web("p", "type" to "password")))
        assertEquals("e", form.username?.id)
    }

    @Test
    fun phoneHintIsAUsernameCandidate() {
        val form = FieldClassifier.parse(listOf(native("tel", InputType.TYPE_CLASS_PHONE, listOf("phone")), native("pw", password)))
        assertEquals("tel", form.username?.id)
    }

    @Test
    fun identifierFirstAndOtpOnlyForms() {
        val first = FieldClassifier.parse(listOf(web("u", "type" to "email", "autocomplete" to "username"), web("n", "type" to "text", "name" to "nickname")))
        assertEquals("u", first.username?.id)
        assertTrue(first.passwords.isEmpty())

        val nothing = FieldClassifier.parse(listOf(web("n", "type" to "text", "name" to "nickname")))
        assertTrue(nothing.isEmpty)

        val otp = FieldClassifier.parse(listOf(native("code", number, listOf("smsOTPCode"))))
        assertEquals("code", otp.otp?.id)
        assertTrue(otp.fillIds.isEmpty())
        assertNull(otp.username)
    }

    @Test
    fun signUpFormKeepsEveryPasswordField() {
        val form = FieldClassifier.parse(listOf(native("u", email), native("p1", password, hints = listOf("newPassword")), native("p2", password)))
        assertEquals(listOf("p1", "p2"), form.passwords.map { it.id })
        assertEquals("u", form.username?.id)
    }

    private fun <T> FieldInfo<T>.typed(v: String) = copy(value = v)
    private fun <T> FieldInfo<T>.focused() = copy(focused = true)

    @Test
    fun aSavedPasswordNeverGoesIntoANewPasswordField() {
        fun fills(vararg f: FieldInfo<String>) = FieldClassifier.parse(f.toList()).fillIds
        val now = web("now", "type" to "password")
        val new = web("new", "type" to "password")
        val again = web("again", "type" to "password")
        // Unmarked: the first is the current password.
        assertEquals(listOf("now"), fills(now, new))
        assertEquals(listOf("now"), fills(now, new, again))
        // Marked, by HTML autocomplete or an Android hint, in any order.
        assertEquals(listOf("now"), fills(web("new", "type" to "password", "autocomplete" to "new-password"), web("now", "type" to "password", "autocomplete" to "section-a current-password")))
        assertEquals(listOf("u"), fills(native("u", email), native("p1", password, hints = listOf("newPassword")), native("p2", password)))
        assertEquals(listOf("u", "p"), fills(native("u", email), native("p", password, hints = listOf("password"))))
    }

    @Test
    fun theSubmittedPasswordIsTheNewOne() {
        fun submitted(vararg f: FieldInfo<String>) = FieldClassifier.parse(f.toList()).submitted()?.second
        fun pw(id: String, value: String, mark: String = "") = web(id, "type" to "password", "autocomplete" to mark).typed(value)
        assertEquals("secret", submitted(pw("p", "secret")))
        assertEquals("secret", submitted(pw("p", "secret", "current-password")))
        assertEquals("new", submitted(pw("a", "old"), pw("b", "new")))
        assertEquals("new", submitted(pw("a", "old"), pw("b", "new"), pw("c", "new")))
        assertEquals("new", submitted(pw("b", "new", "new-password"), pw("a", "old", "current-password")))
        assertEquals("new", submitted(pw("b", "new"), pw("a", "old", "current-password")))
        assertEquals("old", submitted(pw("a", "old"), pw("b", "")))
        assertNull(submitted(pw("a", ""), pw("b", "")))
    }

    /** A shop's account page: sign in on the left, register on the right. */
    @Test
    fun signInAndRegisterOnOnePageAreTwoForms() {
        val user = web("user", "type" to "email", "name" to "login_email")
        val pw = web("pw", "type" to "password")
        val mail = web("mail", "type" to "email", "name" to "register_email")
        val p1 = web("p1", "type" to "password")
        val p2 = web("p2", "type" to "password")

        val signIn = FieldClassifier.parse(listOf(user.focused(), pw, mail, p1, p2))
        assertEquals(listOf("user", "pw"), signIn.fillIds)
        assertEquals("pw", signIn.savePassword?.id)
        assertEquals(listOf("user", "pw"), signIn.ids)
        assertEquals(listOf("pw", "p1", "p2"), signIn.passwords.map { it.id })
        // Nothing focused: the first form.
        assertEquals("pw", FieldClassifier.parse(listOf(user, pw, mail, p1, p2)).savePassword?.id)

        val register = FieldClassifier.parse(listOf(user, pw, mail.focused(), p1, p2))
        assertEquals("mail", register.username?.id)
        assertEquals("p1", register.savePassword?.id)
        assertEquals("p2", FieldClassifier.parse(listOf(user, pw, mail, p1, p2.focused())).savePassword?.id)

        // What was typed is read from the form it was typed in, wherever the focus is by then.
        assertEquals("me" to "one", FieldClassifier.parse(listOf(user.typed("me"), pw.typed("one"), mail, p1, p2)).submitted())
        assertEquals("new@x" to "two", FieldClassifier.parse(listOf(user, pw, mail.typed("new@x"), p1.typed("two"), p2.typed("two"))).submitted())
    }

    @Test
    fun aCodeIsSpreadOverItsBoxes() {
        fun box(id: String, vararg attrs: Pair<String, String>) = web(id, "type" to "tel", *attrs).copy(maxLength = 1)
        val named = FieldClassifier.parse((1..6).map { box("otp$it", "name" to "otp$it") })
        assertEquals((1..6).map { "otp$it" }, named.codeIds)
        assertEquals(named.codeIds, named.ids)
        assertTrue(named.codeOnly)
        assertEquals("123456".mapIndexed { i, c -> "otp${i + 1}" to "$c" }, named.codeValues("123456"))
        // Another length than the code: all of it in the first field, as for a single field.
        assertEquals(listOf("otp1" to "12345678"), named.codeValues("12345678"))

        // Boxes that don't say what they are for, in web pages and apps.
        assertEquals(6, FieldClassifier.parse((1..6).map { box("d$it", "name" to "d$it") }).codeIds.size)
        val apps = FieldClassifier.parse((1..6).map { FieldInfo("n$it", inputType = number, maxLength = 1) })
        assertEquals(6, apps.codeValues("123456").size)
        // Android's hints for one position each say so without a length limit.
        val hinted = FieldClassifier.parse((1..6).map { native("h$it", number, listOf("smsOTPCode$it")) })
        assertEquals("123456".mapIndexed { i, c -> "h${i + 1}" to "$c" }, hinted.codeValues("123456"))
        // Too few to be a code.
        assertTrue(FieldClassifier.parse((1..3).map { box("d$it", "name" to "d$it") }).isEmpty)
        // An ordinary field is still filled whole.
        val one = FieldClassifier.parse(listOf(web("o", "type" to "text", "autocomplete" to "one-time-code").copy(maxLength = 6)))
        assertEquals(listOf("o" to "123456"), one.codeValues("123456"))
    }
}
