package com.p2p.messenger.ui

import android.os.Bundle
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.p2p.messenger.R
import com.p2p.messenger.util.AppLock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The password screen for opening the app.
 *
 * It has two modes, and the screen chooses the mode itself (the caller does not need to know; see `AppLock.guard`). If no password has ever
 * been set, it is "create" mode (two fields, validated). If one is set, it is "enter" mode.
 *
 * The password opens the vault (see util.Vault): until it is entered after a start, no stored key can be decrypted and the core stays
 * closed. In the app it is also the screen barrier against someone who picks up the phone.
 */
class AppLockActivity : AppCompatActivity() {

    private var createMode = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_app_lock)

        createMode = !AppLock.hasPassword(this)

        // First start: the language comes before every other prompt. An upgrade has a password already.
        if (createMode && !com.p2p.messenger.util.LanguagePicker.isChosen(this)) {
            com.p2p.messenger.util.LanguagePicker.showFirstRun(this)
        }

        val title = findViewById<TextView>(R.id.txt_app_lock_title)
        val desc = findViewById<TextView>(R.id.txt_app_lock_desc)
        val password = findViewById<EditText>(R.id.edt_app_lock_password)
        val confirm = findViewById<EditText>(R.id.edt_app_lock_confirm)
        // The app password must never be offered to autofill/keyboard storage (the layout
        // also sets saveEnabled=false and importantForAutofill=no).
        password.isSaveEnabled = false
        confirm.isSaveEnabled = false
        password.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        confirm.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        val error = findViewById<TextView>(R.id.txt_app_lock_error)
        val submit = findViewById<Button>(R.id.btn_app_lock_submit)

        if (createMode) {
            title.setText(R.string.title_app_lock_create)
            desc.setText(R.string.msg_app_lock_create)
            confirm.visibility = View.VISIBLE
            submit.setText(R.string.action_app_lock_save)
            val parent = password.parent as android.view.ViewGroup
            parent.addView(AppLock.strengthMeter(this, password), parent.indexOfChild(password) + 1)
        } else {
            title.setText(R.string.title_app_lock_unlock)
            desc.setText(R.string.msg_app_lock_unlock)
            confirm.visibility = View.GONE
            submit.setText(R.string.action_app_lock_unlock)
            // "Use biometric" under Enter, inserted programmatically (activity_app_lock.xml is not
            // owned here): same parent as the Enter button, directly below it, matching its width.
            // Shown only when a biometric prompt could actually succeed right now (see refreshBiometricButton).
            val parent = submit.parent as android.view.ViewGroup
            // A MaterialButton (not a plain Button) with the Enter button's tint
            // copied over and a full pill corner, so the two match.
            biometricButton = com.google.android.material.button.MaterialButton(this).apply {
                setText(R.string.action_use_biometric)
                layoutParams = android.widget.LinearLayout.LayoutParams(
                    android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                    android.view.ViewGroup.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = (12 * resources.displayMetrics.density).toInt() }
                cornerRadius = (48 * resources.displayMetrics.density).toInt()
                if (submit is com.google.android.material.button.MaterialButton) {
                    backgroundTintList = submit.backgroundTintList
                    setTextColor(submit.currentTextColor)
                }
                visibility = View.GONE
                setOnClickListener { biometricShown = false; showBiometricPrompt(fromButton = true) }
            }
            parent.addView(biometricButton, parent.indexOfChild(submit) + 1)
        }

        submit.setOnClickListener {
            error.visibility = View.GONE
            val entered = password.text.toString()
            if (entered.isBlank()) {
                showError(error, getString(R.string.error_app_lock_empty))
                return@setOnClickListener
            }
            val wait = AppLock.retryWaitSeconds(this)
            if (!createMode && wait > 0) {
                showError(error, getString(R.string.error_app_lock_wait, wait))
                return@setOnClickListener
            }
            val problem = if (createMode) AppLock.passwordProblem(this, entered) else null
            if (problem != null) {
                showError(error, problem)
                return@setOnClickListener
            }
            if (createMode && entered != confirm.text.toString()) {
                showError(error, getString(R.string.error_app_lock_mismatch))
                return@setOnClickListener
            }
            // Argon2id is deliberately slow (see Vault). Run on the main thread, it would freeze the UI visibly.
            submit.isEnabled = false
            lifecycleScope.launch(Dispatchers.IO) {
                val ok = if (createMode) {
                    AppLock.setPassword(this@AppLockActivity, entered)
                } else {
                    AppLock.verifyThrottled(this@AppLockActivity, entered)
                }
                // Unlock here, not on Main: a rotation cancels the scope before withContext runs
                // and a correct password would be lost.
                if (ok) {
                    AppLock.clearFailedAttempts(this@AppLockActivity)
                    AppLock.markUnlocked()
                }
                withContext(Dispatchers.Main) {
                    submit.isEnabled = true
                    if (ok) {
                        finish()
                    } else {
                        password.text.clear()
                        showError(error, getString(R.string.error_app_lock_wrong))
                    }
                }
            }
        }

        // The keyboard's done or OK key also unlocks. In create mode the first field moves to the confirm field, and the last field submits.
        if (createMode) password.imeOptions = EditorInfo.IME_ACTION_NEXT
        val submitOnIme = TextView.OnEditorActionListener { _, actionId, event ->
            val enterKey = event?.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN
            if (actionId == EditorInfo.IME_ACTION_DONE || actionId == EditorInfo.IME_ACTION_GO || enterKey) {
                if (submit.isEnabled) submit.performClick()
                true
            } else {
                false
            }
        }
        (if (createMode) confirm else password).setOnEditorActionListener(submitOnIme)

        // The back key cannot skip the lock. If the lock screen is closing, the app exits completely, so no activity from the stack stays visible behind it.
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                finishAffinity()
            }
        })
    }

    /** A second lock screen may have unlocked the app meanwhile. */
    override fun onStart() {
        super.onStart()
        if (AppLock.isUnlocked()) finish()
    }

    override fun onResume() {
        super.onResume()
        // Re-arm after a dismissed prompt: returning to the foreground may show it again.
        // A hard error (see showBiometricPrompt) stays latched and never re-prompts.
        if (!biometricHardError) biometricShown = false
        refreshBiometricButton()
        window.decorView.post { maybeBiometric() }
    }

    override fun onStop() {
        super.onStop()
        biometricShown = false
    }

    /** Once per showing of this screen. */
    private var biometricShown = false
    /** Latched after a hard biometric error (no hardware/biometrics, lockout): no prompt loop. */
    private var biometricHardError = false
    private var biometricButton: Button? = null

    private fun refreshBiometricButton() {
        val btn = biometricButton ?: return
        // Hidden while the vault is locked (initial launch / cold start): the
        // password must open the vault first, and a biometric prompt there
        // could only fail. After a warm lock (vault still open because
        // biometric unlock is on) the button shows as usual.
        btn.visibility = if (!createMode && !biometricHardError && !isFinishing && !AppLock.isUnlocked() &&
            com.p2p.messenger.util.Vault.isOpen() &&
            AppLock.biometricEnabled(this) && AppLock.biometricAvailable(this)
        ) View.VISIBLE else View.GONE
    }

    private fun maybeBiometric() {
        if (biometricHardError) return
        showBiometricPrompt(fromButton = false)
    }

    /**
     * Fingerprint or face instead of the password, when turned on in Settings and the vault is already open in this
     * process (owner decision: a cold start, with the vault closed, always needs the password). Cancel falls back to the password.
     */
    private fun showBiometricPrompt(fromButton: Boolean = false) {
        // Below API 30 the platform prompt cannot require BIOMETRIC_STRONG and
        // no AndroidX biometric dep is included: keep the PIN/password path only.
        if (android.os.Build.VERSION.SDK_INT < 30) return
        // Both the automatic prompt and the button require an open vault
        // (warm lock only); with the vault closed the password comes first.
        if (!com.p2p.messenger.util.Vault.isOpen()) return
        if (createMode || biometricShown || isFinishing || AppLock.isUnlocked() ||
            !AppLock.biometricEnabled(this) || !AppLock.biometricAvailable(this)
        ) return
        biometricShown = true
        val builder = android.hardware.biometrics.BiometricPrompt.Builder(this)
            .setTitle(getString(R.string.title_app_lock_unlock))
            .setNegativeButton(getString(R.string.biometric_use_password), mainExecutor) { _, _ -> }
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            builder.setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
        }
        builder.build().authenticate(android.os.CancellationSignal(), mainExecutor,
            object : android.hardware.biometrics.BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: android.hardware.biometrics.BiometricPrompt.AuthenticationResult?) {
                    if (!com.p2p.messenger.util.Vault.isOpen()) {
                        // Biometric verified, but it cannot open the vault: stay
                        // on this screen and ask for the password instead.
                        biometricShown = false
                        findViewById<TextView>(R.id.txt_app_lock_error)?.let {
                            showError(it, getString(R.string.ui2_biometric_vault_closed))
                        }
                        refreshBiometricButton()
                        return
                    }
                    // The same as a correct password: the vault is open already.
                    AppLock.clearFailedAttempts(this@AppLockActivity)
                    AppLock.markUnlocked()
                    finish()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    // Hard errors (no hardware/biometrics enrolled, lockout, hardware unavailable):
                    // latch and hide the button so onResume never loops the prompt. User cancel
                    // (5/10) and negative button are not hard: the password field stays usable and
                    // the next resume re-arms via onResume.
                    val hard = errorCode in intArrayOf(
                        android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE,
                        android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS,
                        android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT,
                        android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
                        android.hardware.biometrics.BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT
                    )
                    if (hard) {
                        biometricHardError = true
                        refreshBiometricButton()
                    } else {
                        // Transient error (e.g. HW unavailable briefly): re-arm so the button /
                        // next resume can prompt again without waiting for the screen to stop.
                        biometricShown = false
                    }
                }
            })
    }

    private fun showError(view: TextView, message: String) {
        view.text = message
        view.visibility = View.VISIBLE
    }
}
