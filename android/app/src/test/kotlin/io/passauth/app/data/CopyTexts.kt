package io.passauth.app.data

/** An account's offline copies as text (the app reads and writes them piece by piece). */
fun CopyFiles.writeChecked(id: String, json: String) = saveChecked(id) { it.write(json.encodeToByteArray()) }

fun CopyFiles.readChecked(id: String): String? = openChecked(id)?.use { it.readBytes().decodeToString() }

fun CopyFiles.writeRefreshed(id: String, json: String) = saveRefreshed(id) { it.write(json.encodeToByteArray()) }

fun CopyFiles.readRefreshed(id: String): String? = openRefreshed(id)?.use { it.readBytes().decodeToString() }

fun SecureStore.readCache(id: String): String? = openCache(id)?.use { it.readBytes().decodeToString() }
