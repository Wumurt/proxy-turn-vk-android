package com.wdtt.client

import android.content.Context
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

/**
 * Отпечатки SSH-ключей хостов, к которым уже подключались, — аналог
 * known_hosts. Хранится в открытом виде: отпечаток не секрет, как и
 * `adminCertPin` в [ServersStore].
 *
 * Запись заводится при первом успешном подключении; расхождение при следующем
 * означает либо переустановленный сервер, либо чужой хост на том конце —
 * различить их автоматически нельзя, поэтому решение оставлено пользователю
 * (действие «Принять новый ключ»).
 */
class KnownHostsStore(context: Context) {
    private val appContext = context.applicationContext

    companion object {
        private val Context.dataStore by preferencesDataStore("known_hosts")
        private fun hostKey(id: String) = stringPreferencesKey("host_$id")
    }

    /** Пустая строка означает «про этот адрес ничего не знаем». */
    suspend fun fingerprint(host: String, port: Int): String = withContext(Dispatchers.IO) {
        appContext.dataStore.data.first()[hostKey(knownHostId(host, port))].orEmpty()
    }

    suspend fun remember(host: String, port: Int, fingerprint: String) {
        withContext(Dispatchers.IO) {
            appContext.dataStore.edit { it[hostKey(knownHostId(host, port))] = fingerprint }
        }
    }

    /** Забыть ключ: следующее подключение запомнит предъявленный заново. */
    suspend fun forget(host: String, port: Int) {
        withContext(Dispatchers.IO) {
            appContext.dataStore.edit { it.remove(hostKey(knownHostId(host, port))) }
        }
    }
}
