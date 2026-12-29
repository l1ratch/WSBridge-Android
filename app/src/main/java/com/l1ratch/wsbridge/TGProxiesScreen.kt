package com.l1ratch.wsbridge

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.l1ratch.wsbridge.tunnel.HandshakeFragmenter
import com.l1ratch.wsbridge.tunnel.ProxyEndpoint

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TGProxiesScreen(navigate: (String) -> Unit) {
    var proxies by remember { mutableStateOf(TunnelManager.tgProxyURLs) }
    var selectedKey by remember { mutableStateOf(TunnelManager.selectedTGProxyKey) }
    var fragEnabled by remember { mutableStateOf(TunnelManager.fragmentEnabled) }
    var splitRaw by remember { mutableStateOf(TunnelManager.fragmentSplitModeRaw) }
    var delayRaw by remember { mutableStateOf(TunnelManager.fragmentDelayRaw) }
    var legacyWorker by remember { mutableStateOf(TunnelManager.legacyWorkerEnabled) }
    var legacyKws by remember { mutableStateOf(TunnelManager.legacyKwsEnabled) }
    var showAddDialog by remember { mutableStateOf(false) }

    val locked = TunnelManager.running

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Прокси Telegram") },
                navigationIcon = {
                    IconButton(onClick = { navigate("main") }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                },
                actions = {
                    IconButton(onClick = { showAddDialog = true }, enabled = !locked) {
                        Icon(Icons.Default.Add, contentDescription = "Добавить прокси")
                    }
                },
            )
        },
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Фрагментация хендшейка", style = MaterialTheme.typography.titleMedium)
                        Switch(
                            checked = fragEnabled,
                            enabled = !locked,
                            onCheckedChange = {
                                fragEnabled = it
                                TunnelManager.fragmentEnabled = it
                            },
                        )
                    }
                    Text(
                        "Для FakeTLS MTProto (ee) режет TLS ClientHello посреди SNI. " +
                            "Для SOCKS5 режет CONNECT на [:4] + пауза + [4:] с TCP_NODELAY.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (fragEnabled) {
                        Text("Режим резки", style = MaterialTheme.typography.labelLarge)
                        HandshakeFragmenter.SplitMode.entries.forEach { mode ->
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(
                                    selected = splitRaw == mode.raw,
                                    enabled = !locked,
                                    onClick = {
                                        splitRaw = mode.raw
                                        TunnelManager.fragmentSplitModeRaw = mode.raw
                                    },
                                )
                                Text(mode.title, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                        Text("Задержка", style = MaterialTheme.typography.labelLarge)
                        HandshakeFragmenter.DelayPreset.entries.forEach { preset ->
                            Row(
                                Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                RadioButton(
                                    selected = delayRaw == preset.raw,
                                    enabled = !locked,
                                    onClick = {
                                        delayRaw = preset.raw
                                        TunnelManager.fragmentDelayRaw = preset.raw
                                    },
                                )
                                Text(preset.title, style = MaterialTheme.typography.bodyMedium)
                            }
                        }
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Список прокси (без VDS)", style = MaterialTheme.typography.titleMedium)
                    if (proxies.isEmpty()) {
                        Text(
                            "Добавьте tg://proxy?…&secret=ee… или socks5://[user:pass@]host:port",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = selectedKey.isEmpty(),
                                enabled = !locked,
                                onClick = {
                                    selectedKey = ""
                                    TunnelManager.selectedTGProxyKey = ""
                                },
                            )
                            Column {
                                Text("Авто", style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    "Сам выбирает рабочий прокси",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    proxies.forEachIndexed { idx, raw ->
                        val ep = ProxyEndpoint.parse(raw)
                        val key = ep?.healthKey.orEmpty()
                        val isActive = TunnelManager.running && key.isNotEmpty() && TunnelManager.activeTGProxyKey == key
                        Row(
                            Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(
                                selected = key.isNotEmpty() && selectedKey == key,
                                enabled = !locked && key.isNotEmpty(),
                                onClick = {
                                    selectedKey = key
                                    TunnelManager.selectedTGProxyKey = key
                                },
                            )
                            Column(Modifier.weight(1f)) {
                                Text(
                                    ep?.let { "${it.host}:${it.port}" } ?: raw,
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                )
                                if (isActive) {
                                    val rtt = TunnelManager.activeTGProxyRttMs
                                    Text(
                                        if (rtt > 0) "Активен · $rtt мс" else "Активен",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.primary,
                                    )
                                }
                            }
                            IconButton(
                                enabled = !locked,
                                onClick = {
                                    if (key == selectedKey) {
                                        selectedKey = ""
                                        TunnelManager.selectedTGProxyKey = ""
                                    }
                                    val next = proxies.toMutableList().also { it.removeAt(idx) }
                                    proxies = next
                                    TunnelManager.tgProxyURLs = next
                                },
                            ) {
                                Icon(Icons.Default.Delete, contentDescription = "Удалить")
                            }
                        }
                    }
                    Button(onClick = { showAddDialog = true }, enabled = !locked, modifier = Modifier.fillMaxWidth()) {
                        Text("Добавить прокси")
                    }
                }
            }

            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Резерв / Устаревшее", style = MaterialTheme.typography.titleMedium)
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("CF Worker / реле")
                        Switch(
                            checked = legacyWorker,
                            enabled = !locked,
                            onCheckedChange = {
                                legacyWorker = it
                                TunnelManager.legacyWorkerEnabled = it
                            },
                        )
                    }
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("kws-фронты (старый каскад)")
                        Switch(
                            checked = legacyKws,
                            enabled = !locked,
                            onCheckedChange = {
                                legacyKws = it
                                TunnelManager.legacyKwsEnabled = it
                            },
                        )
                    }
                }
            }
            if (locked) {
                Text(
                    "Выключите туннель, чтобы изменить прокси или параметры фрагментации.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Spacer(Modifier.height(12.dp))
        }
    }

    if (showAddDialog) {
        var input by remember { mutableStateOf("") }
        val trimmed = input.trim()
        val parsed = ProxyEndpoint.parse(trimmed)
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("Новый прокси Telegram") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        label = { Text("tg://proxy?…&secret=ee… или socks5://…") },
                        singleLine = false,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (trimmed.isNotEmpty()) {
                        when {
                            parsed != null -> Text(
                                "Распознано: ${parsed.display}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            ProxyEndpoint.isLegacyMTProtoLink(trimmed) -> Text(
                                "Поддерживаются только FakeTLS (ee…) ссылки.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            else -> Text(
                                "Неверный формат ссылки.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = parsed != null,
                    onClick = {
                        if (parsed != null && !proxies.contains(trimmed)) {
                            val next = proxies + trimmed
                            proxies = next
                            TunnelManager.tgProxyURLs = next
                        }
                        showAddDialog = false
                    },
                ) { Text("Сохранить") }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("Отмена") }
            },
        )
    }
}
