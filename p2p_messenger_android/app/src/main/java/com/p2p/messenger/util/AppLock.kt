package com.p2p.messenger.util

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import com.p2p.messenger.P2PLib
import com.p2p.messenger.R
import com.p2p.messenger.ui.AppLockActivity

/**
 * A password that opens the app.
 *
 * The password itself is stored nowhere. It opens the [Vault]: an Argon2id key of the password unwraps the vault
 * key, and every stored secret (identity keys, database key, history and archive keys) is sealed with that vault key
 * on top of the Keystore. So the password is not only a screen: without it nothing on disk opens, even for root.
 * Checking the password is opening the vault (a wrong password fails the AES-GCM tag); there is no separate hash.
 *
 * The password must never be empty. So neither the first setup (`AppLockActivity` CREATE mode) nor a change
 * (SettingsFragment) accepts an empty value, and there is no way to remove the password entirely.
 */
object AppLock {
    private const val PREFS_NAME = "p2p_settings"
    /** A copy of the vault file is guessed offline at Argon2id cost per try, so the length is the rest of the defence. */
    const val MIN_PASSWORD_LENGTH = 8

    /** Lock state for the life of the process. NOT written to disk. When the process dies, or the app goes to the
     *  background and `lock()` is called, the password is asked again. */
    @Volatile private var unlocked = false

    /** Screens whose content is hidden under the password prompt, shown again by [markUnlocked]. Weak keys:
     *  a destroyed activity drops out on its own. */
    private val hiddenContent =
        java.util.Collections.newSetFromMap(java.util.WeakHashMap<Activity, Boolean>())

    /** See `beginTrustedExcursion`. The first background transition after this time (elapsedRealtime) passes without
     *  locking. The timestamp is used, not a plain flag. See `TRUSTED_EXCURSION_WINDOW_MS`. */
    @Volatile private var excursionValidUntil = 0L

    /**
     * How long a "trusted exit" marker stays valid.
     *
     * The marker needs a time limit. `beginTrustedExcursion()` can be called for an external screen that never opens, and then
     * the marker stays set: the next real background transition (the user pressing Home) passes without a lock. Example: the
     * POST_NOTIFICATIONS permission denied twice on Android 13+. `launch()` then denies at once without a dialog, and the app
     * never goes to the background.
     *
     * The time window closes this structurally. An activity we really started sends us to the background within
     * milliseconds. A marker for a screen that never opened expires by itself.
     */
    private const val TRUSTED_EXCURSION_WINDOW_MS = 5_000L
    private const val MAX_EXCURSION_MS = 60_000L  // same as BACKGROUND_LOCK_MS
    @Volatile private var excursionLeftAt = 0L

    /** If the app stays in the background longer than this, the password is asked (the screen locks at once, see `lockNow`).
     *  Short transitions do not ask. */
    private const val BACKGROUND_LOCK_MS = 60_000L
    @Volatile private var backgroundedAt = 0L

    /** Idle lock is always 1 minute; there is no setting for it any more. The
     *  key/constants and the two accessors below are kept (fixed at 1) so any
     *  other call site keeps compiling; the stored pref, if any, is ignored. */
    const val KEY_IDLE_TIMEOUT_MINUTES = "idle_timeout_minutes"
    const val IDLE_TIMEOUT_DEFAULT_MINUTES = 1

    fun idleTimeoutMinutes(context: Context): Int = IDLE_TIMEOUT_DEFAULT_MINUTES

    fun setIdleTimeoutMinutes(context: Context, minutes: Int) { /* fixed at 1 minute: no-op */ }

    /** Background-lock threshold in ms: always the fixed 60 s. */
    fun backgroundLockMs(context: Context): Long = BACKGROUND_LOCK_MS

    fun hasPassword(context: Context): Boolean = Vault.exists(context)

    /** Why [password] is refused (first missed rule of api `password_check`), or null when it is accepted. */
    fun passwordProblem(context: Context, password: String): String? {
        val flags = P2PLib.passwordCheck(password) and 0xff
        return when {
            password.isBlank() -> context.getString(R.string.error_app_lock_empty)
            flags and 1 != 0 -> context.getString(R.string.error_app_lock_short, MIN_PASSWORD_LENGTH)
            flags and 2 != 0 -> context.getString(R.string.error_app_lock_lower)
            flags and 4 != 0 -> context.getString(R.string.error_app_lock_upper)
            flags and 8 != 0 -> context.getString(R.string.error_app_lock_special)
            flags and 16 != 0 -> context.getString(R.string.error_app_lock_predictable)
            else -> null
        }
    }

    /** A bar + label under [field] that shows the strength while the password is typed. Returns the view to add. */
    fun strengthMeter(context: Context, field: EditText): View {
        val bar = ProgressBar(context, null, android.R.attr.progressBarStyleHorizontal).apply { max = 4 }
        val label = TextView(context).apply { textSize = 13f; setText(R.string.pw_rules_hint) }
        val names = intArrayOf(R.string.pw_strength_0, R.string.pw_strength_1, R.string.pw_strength_2, R.string.pw_strength_3, R.string.pw_strength_4)
        field.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val pw = s?.toString().orEmpty()
                if (pw.isEmpty()) { bar.progress = 0; label.setText(R.string.pw_rules_hint); return }
                val strength = (P2PLib.passwordCheck(pw) shr 8).coerceIn(0, 4)
                bar.progress = strength
                val problem = passwordProblem(context, pw)
                label.text = context.getString(R.string.pw_strength_label, context.getString(names[strength])) +
                    (problem?.let { "\n$it" } ?: "")
            }
        })
        return LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, (6 * resources.displayMetrics.density).toInt(), 0, 0)
            addView(bar); addView(label)
        }
    }

    /** First password, or a new one for the open vault. Returns `false` and writes NOTHING if the password breaks a rule. */
    fun setPassword(context: Context, password: String): Boolean {
        if (passwordProblem(context, password) != null) return false
        return if (Vault.exists(context)) Vault.changePassword(context, password) else Vault.create(context, password)
    }

    /** Opens the vault with [password] (or, when it is open, checks that [password] opens it). Slow on purpose (Argon2id). */
    fun verify(context: Context, password: String): Boolean = Vault.open(context, password)

    fun isUnlocked(): Boolean = unlocked

    /** Fingerprint/face unlock of the app lock (Settings). Only while the vault is already open in this process:
     *  a cold start always asks for the password, which opens the vault. */
    private const val KEY_BIOMETRIC = "app_lock_biometric"

    fun biometricEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_BIOMETRIC, true)

    fun setBiometricEnabled(context: Context, on: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().putBoolean(KEY_BIOMETRIC, on).commit()
    }

    /** A strong biometric is enrolled and usable. Below API 30 the platform
     *  prompt cannot be restricted to BIOMETRIC_STRONG (and no AndroidX
     *  biometric dependency is present), so biometric unlock is disabled
     *  there and the PIN/password path is the only way in. */
    fun biometricAvailable(context: Context): Boolean {
        if (android.os.Build.VERSION.SDK_INT < 30) return false
        val manager = context.getSystemService(android.hardware.biometrics.BiometricManager::class.java) ?: return false
        val result = manager.canAuthenticate(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return result == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS
    }

    fun markUnlocked() {
        unlocked = true
        // A screen that was hidden under the prompt is shown again here, not
        // only on its next resume: in two-pane embedding the left activity can
        // stay RESUMED while the lock screen is up, so it never gets another
        // resume and stayed blank after unlocking.
        val hidden = synchronized(hiddenContent) {
            hiddenContent.toList().also { hiddenContent.clear() }
        }
        if (hidden.isEmpty()) return
        // Called from the password check on a worker thread: views belong to
        // the main thread.
        val show = {
            // Re-checked here: the app may have been locked again between the
            // post and this run, and showing then would expose the content.
            if (unlocked) {
                hidden.forEach { activity ->
                    activity.findViewById<View>(android.R.id.content)?.visibility = View.VISIBLE
                }
            } else {
                // Still locked: keep them tracked, or the next unlock finds an
                // empty set and a pane that never resumes stays invisible.
                synchronized(hiddenContent) {
                    hiddenContent.addAll(hidden)
                    Unit
                }
            }
        }
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            show()
        } else {
            android.os.Handler(android.os.Looper.getMainLooper()).post(show)
        }
    }

    /** Failed attempts are stored, so a force stop does not reset them. The wait is measured with elapsed time since boot.
     *  The wall clock is used only to re-anchor the wait after a reboot (see `retryWaitSeconds`). */
    private const val FREE_ATTEMPTS = 5
    private const val KEY_FAILED_ATTEMPTS = "app_lock_failed_attempts"
    private const val KEY_WAIT_FROM = "app_lock_wait_from_elapsed"
    private const val KEY_WAIT_MS = "app_lock_wait_ms"
    private const val KEY_WAIT_WALL = "app_lock_wait_wall"

    /** Seconds until the next attempt is allowed. 0 = now. */
    fun retryWaitSeconds(context: Context): Int {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val waitMs = prefs.getLong(KEY_WAIT_MS, 0L)
        if (waitMs <= 0L) return 0
        val now = SystemClock.elapsedRealtime()
        var from = prefs.getLong(KEY_WAIT_FROM, 0L)
        if (now < from) {
            // After a reboot the time since boot restarts. Re-anchor from the wall clock saved at the failure, so the reboot
            // does not refund the wait. But credit no more than the uptime since boot: a clock set forward before opening the
            // app must not skip the wait.
            val wallPassed = (System.currentTimeMillis() - prefs.getLong(KEY_WAIT_WALL, 0L)).coerceIn(0L, minOf(waitMs, now))
            from = now - wallPassed
            prefs.edit().putLong(KEY_WAIT_FROM, from).apply()
        }
        return ((from + waitMs - now).coerceAtLeast(0L) + 999).div(1000).toInt()
    }

    /** After [FREE_ATTEMPTS] wrong passwords: 30 s, doubling up to 16 min. */
    fun noteFailedAttempt(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val failed = prefs.getInt(KEY_FAILED_ATTEMPTS, 0) + 1
        val over = failed - FREE_ATTEMPTS
        val edit = prefs.edit().putInt(KEY_FAILED_ATTEMPTS, failed)
        if (over >= 0) {
            edit.putLong(KEY_WAIT_FROM, SystemClock.elapsedRealtime())
                .putLong(KEY_WAIT_WALL, System.currentTimeMillis())
                .putLong(KEY_WAIT_MS, 30_000L shl over.coerceAtMost(5))
        }
        // Synchronous: a process killed right after a wrong guess must still count it.
        edit.commit()
    }

    /** Password check for flows outside the lock screen (password change). It applies the same wait and failure counting as the
     *  prompt. Returns false while waiting. */
    /** One attempt at a time: a screen recreated by a rotation cannot start guesses alongside one still being checked. */
    @Synchronized
    fun verifyThrottled(context: Context, password: String): Boolean {
        if (retryWaitSeconds(context) > 0) return false
        val ok = verify(context, password)
        if (ok) clearFailedAttempts(context) else noteFailedAttempt(context)
        return ok
    }

    fun clearFailedAttempts(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
            .remove(KEY_FAILED_ATTEMPTS).remove(KEY_WAIT_FROM).remove(KEY_WAIT_MS).remove(KEY_WAIT_WALL).apply()
    }

    /**
     * A user report: "after the internal file picker or the camera for a message, don't ask for the password."
     *
     * The problem is structural. The system file picker (SAF / DocumentsUI), the runtime permission dialog, external viewers
     * and system settings screens are activities in OTHER processes. When they open, all of OUR activities get `onStop`, the
     * started-activity count drops to 0, and `lock()` fires. The user never left the app, so asking for the password on
     * return is a plain bug.
     *
     * So every call site that hands control to an outside screen (see where this function is called) announces it first,
     * and the NEXT single background transition is not locked.
     *
     * KNOWN LIMIT: if the user presses Home while the picker or permission screen is open, the flag is already used up. Our
     * activities have stopped at that point, and no second `onStop` arrives. So the password is not asked on that return
     * either. The lock then applies only on the NEXT real background transition. Closing this would need to know which
     * activity is in front, and Android deliberately does not give apps that. This is a deliberate trade: a wrong lock is a
     * frequent and visible error, and this gap is rarer.
     */
    fun beginTrustedExcursion() {
        excursionValidUntil = SystemClock.elapsedRealtime() + TRUSTED_EXCURSION_WINDOW_MS
    }

    /** Our screen was covered within the window (a chooser or a dialog of another app). The excursion holds until our screen
     *  comes back, however long the user takes to pick an app there. */
    @Volatile private var excursionCovered = false

    fun excursionPaused() {
        val validUntil = excursionValidUntil
        if (validUntil != 0L && SystemClock.elapsedRealtime() < validUntil) excursionCovered = true
    }

    /** Our screen is back without the app having left: the excursion ended. */
    fun excursionResumed() {
        excursionCovered = false
        // Also clear the window: leaving it set let a Home press within the remaining
        // 5 s skip the lock (lock() treated it as still in excursion).
        excursionValidUntil = 0L
    }

    /** See P2PApplication.onActivityStopped. Called when the app goes fully to the background. */
    fun lock() {
        val validUntil = excursionValidUntil
        val covered = excursionCovered
        excursionValidUntil = 0L
        excursionCovered = false
        // `elapsedRealtime`, not the wall clock. The window cannot move even if the user or the network changes the clock.
        val inWindow = validUntil != 0L && SystemClock.elapsedRealtime() < validUntil
        if (covered || inWindow) {
            excursionLeftAt = SystemClock.elapsedRealtime()
            // Left later from a chooser: the user may have gone Home from it, so the usual background timeout applies, not
            // the long excursion one.
            excursionLimitMs = if (inWindow) MAX_EXCURSION_MS else BACKGROUND_LOCK_MS
            return
        }
        backgroundedAt = SystemClock.elapsedRealtime()
    }

    /** Screen off: lock at once, with no delay. */
    fun lockNow(context: Context?) {
        if (!unlocked) return
        unlocked = false
        // Screen gate only: the vault stays open, with or without biometric
        // unlock, so the service keeps signing, answering handshakes and
        // receiving while the screen is locked (owner decision 2026-12-15).
        if (context == null) return
        val leftAt = excursionLeftAt
        if (leftAt == 0L) {
            purgePlainCache(context)
            return
        }
        // An external viewer may still have a decrypted file open. Purge when the user comes back (`guard`), at the latest
        // when the excursion would have timed out anyway.
        purgePending = true
        purgeContext = context.applicationContext
        val wait = (leftAt + excursionLimitMs - SystemClock.elapsedRealtime()).coerceAtLeast(0L)
        // An alarm, not a Handler delay: the uptime clock stops while the locked phone sleeps.
        val alarms = context.getSystemService(android.app.AlarmManager::class.java)
        alarms.cancel(purgeLater)
        alarms.set(android.app.AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + wait, "typeon:purge", purgeLater, mainHandler)
    }

    /** `lockNow` during a trusted excursion: the purge waits for the excursion to end. */
    @Volatile private var purgePending = false
    @Volatile private var purgeContext: Context? = null
    @Volatile private var excursionLimitMs = MAX_EXCURSION_MS
    private val mainHandler by lazy { android.os.Handler(android.os.Looper.getMainLooper()) }
    private val purgeLater = android.app.AlarmManager.OnAlarmListener {
        val context = purgeContext
        if (purgePending && context != null) {
            purgePending = false
            purgePlainCache(context)
        }
    }

    /** Decrypted attachment copies do not outlive the unlocked session. This happens only where the lock really engages.
     *  A trusted excursion (picker, external viewer) keeps `unlocked`, so the file it has open stays. */
    private fun purgePlainCache(context: Context) {
        if (!hasPassword(context)) return
        // Off the main thread: deleting large decrypted videos takes time. File names are unique, so order does not matter.
        val files = context.filesDir
        val cache = context.cacheDir
        Thread {
            java.io.File(files, "attachments/plain_cache").listFiles()?.forEach { it.deleteRecursively() }
            // Decrypted full-screen avatar copies (AvatarUtil.openFullscreen).
            java.io.File(cache, "avatar_view").listFiles()?.forEach { it.deleteRecursively() }
        }.start()
    }

    /**
     * Called from `onActivityStarted` of EVERY activity (see P2PApplication). It is not only in MainActivity,
     * so that opening ChatActivity straight from a notification cannot skip the lock.
     *
     * If no password has been set yet, the same screen opens in CREATE mode. A state with no password cannot be permanent:
     * the user must set one.
     */
    fun guard(activity: Activity) {
        // The call screen works like a phone call: answer or decline without the app password. Since the app locks on
        // screen-off, the password prompt would otherwise cover every incoming call. Everything else stays guarded.
        if (activity is AppLockActivity) return
        // If a trusted navigation deferred the lock, and the user pressed Home from the picker and came back a long time later,
        // the app must open locked. Otherwise it would stay unlocked forever.
        val wasUnlocked = unlocked
        val leftAt = excursionLeftAt
        if (leftAt != 0L) {
            excursionLeftAt = 0L
            val excursionEffective = maxOf(excursionLimitMs, backgroundLockMs(activity))
            if (SystemClock.elapsedRealtime() - leftAt > excursionEffective) unlocked = false
        }
        val bgAt = backgroundedAt
        backgroundedAt = 0L
        // Idle lock is always 1 minute (BACKGROUND_LOCK_MS). Cold start / reboot
        // never reaches here unlocked: `unlocked` starts false in a new process.
        if (bgAt != 0L && SystemClock.elapsedRealtime() - bgAt > backgroundLockMs(activity)) unlocked = false
        if ((wasUnlocked && !unlocked) || purgePending) {
            purgePending = false
            activity.getSystemService(android.app.AlarmManager::class.java).cancel(purgeLater)
            purgePlainCache(activity)
        }
        // After the timeouts above. Skipping them here let the call screen's own stop renew `backgroundedAt`, so the app opened
        // without the password for a minute after any call.
        if (activity is com.p2p.messenger.ui.CallActivity) return
        // The screen under the prompt is drawn for a moment before the prompt covers it. Its content stays hidden until the
        // password is entered.
        val content = activity.findViewById<View>(android.R.id.content)
        if (unlocked) {
            content?.visibility = View.VISIBLE
            synchronized(hiddenContent) { hiddenContent.remove(activity) }
            return
        }
        // Hidden until the password is entered; `markUnlocked` shows it again
        // even when this activity never resumes (two-pane embedding).
        content?.visibility = View.INVISIBLE
        synchronized(hiddenContent) { hiddenContent.add(activity) }
        // No "already showing" short-circuit: an activity started over the prompt (a notification with CLEAR_TOP) would finish
        // it and stay open unlocked. SINGLE_TOP keeps a prompt that is already on top from stacking.
        activity.startActivity(
            Intent(activity, AppLockActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NO_ANIMATION)
        )
    }
}
