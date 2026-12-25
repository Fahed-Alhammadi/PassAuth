package io.passauth.app.data

import java.io.IOException
import java.net.UnknownHostException
import java.security.cert.CertificateException
import java.security.cert.CertPathValidatorException
import javax.net.ssl.SSLPeerUnverifiedException

/** Why a server gave no answer. */
enum class Unreachable {
    /** The name doesn't lead to a server (a typing error, or no connection to ask). */
    UnknownHost,

    /** Its certificate isn't trusted by Android, or is for another name. */
    Certificate,
    Other,
    ;

    companion object {
        fun of(e: IOException): Unreachable {
            val causes = generateSequence<Throwable>(e) { it.cause }.take(10).toList()
            return when {
                causes.any { it is SSLPeerUnverifiedException || it is CertificateException || it is CertPathValidatorException } -> Certificate
                causes.any { it is UnknownHostException } -> UnknownHost
                else -> Other
            }
        }
    }
}

/** What "Connect to your PassAuth server" says; [online]: whether the phone has a connection at all. */
internal fun Unreachable?.setupText(online: Boolean): String = when {
    !online -> "You're not connected. Check your internet connection and try again."
    this == Unreachable.UnknownHost -> "There's no server with that name. Check the address for typing errors."
    this == Unreachable.Certificate ->
        "This server's certificate isn't trusted, so PassAuth didn't connect. The person who runs the server can fix it with a certificate for this address from a public authority."
    else -> "No PassAuth server answered at that address."
}
