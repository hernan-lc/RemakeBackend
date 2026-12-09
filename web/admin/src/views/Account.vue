<template>
  <div class="flex flex-col gap-5">
    <PageHeader :title="t('app.account')" :description="copy.description" />
    <div class="grid items-start gap-5 xl:grid-cols-[minmax(0,0.8fr)_minmax(0,1.6fr)]">
    <StateBlock :loading="isPending" :error="!!error" :retry="true" @retry="refetch">
      <AppCard v-if="me" label="account-details">
        <p class="mb-5 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300">{{ copy.profile }}</p>
        <div class="flex flex-col items-start gap-4">
          <span class="flex size-12 shrink-0 items-center justify-center rounded-full bg-indigo-100 font-semibold text-indigo-700 dark:bg-indigo-500/15 dark:text-indigo-300">{{ me.name?.charAt(0).toUpperCase() || 'A' }}</span>
          <div class="min-w-0 flex-1">
            <h2 class="text-lg font-semibold">{{ me.name }}</h2>
            <p class="break-all text-xs text-slate-600 dark:text-slate-300">{{ me.email }}</p>
          </div>
          <div class="flex flex-wrap gap-1">
            <AppBadge v-for="role in me.roles" :key="role" tone="info">{{ role }}</AppBadge>
          </div>
        </div>
        <div class="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700"><AppButton variant="secondary" icon="logout" to="/logout">{{ t('app.logout') }}</AppButton></div>
      </AppCard>
    </StateBlock>

    <div class="flex min-w-0 flex-col gap-5">
      <div><h2 class="text-lg font-semibold">{{ copy.access }}</h2><p class="mt-1 text-sm text-slate-600 dark:text-slate-300">{{ copy.accessHint }}</p></div>
      <AppCard label="linked-providers" :title="t('auth.linkedProviders')">
        <StateBlock :loading="providersPending" :error="providersFailed" :retry="true" @retry="refetchProviders">
          <ul v-if="providers?.length" class="divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="provider in providers" :key="provider.providerId" class="flex flex-wrap items-center gap-2 py-3 text-sm first:pt-0 last:pb-0">
              <AppBadge tone="neutral">{{ provider.providerId }}</AppBadge>
              <span class="min-w-0 flex-1 break-words text-xs text-slate-600 dark:text-slate-300">{{ provider.accountId }}</span>
              <AppButton v-if="providers.length > 1" variant="secondary" size="sm"
                :loading="unlinking === provider.providerId" :disabled="!!unlinking"
                @click="confirming === provider.providerId ? unlink(provider.providerId) : (confirming = provider.providerId)">
                {{ confirming === provider.providerId ? t('states.confirm') : t('auth.unlink') }}
              </AppButton>
              <AppButton v-if="confirming === provider.providerId" size="sm" variant="ghost" :disabled="!!unlinking" @click="confirming = null">{{ t('states.cancel') }}</AppButton>
            </li>
          </ul>
          <p v-else class="py-3 text-sm text-slate-600 dark:text-slate-300">{{ copy.noProviders }}</p>
          <p v-if="unlinkFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
        </StateBlock>
      </AppCard>
      <AppCard label="plan-usage" :title="copy.plan">
        <StateBlock :loading="planPending" :error="planFailed" :retry="true" @retry="refetchPlan">
          <div v-if="plan" class="flex flex-col gap-4">
            <p class="text-sm text-slate-700 dark:text-slate-300">{{ copy.currentPlan }} <AppBadge tone="info">{{ plan.plan }}</AppBadge></p>
            <ul class="grid gap-2 text-sm text-slate-700 sm:grid-cols-2 dark:text-slate-300">
              <li v-for="row in usageRows" :key="row.label">{{ row.label }}: <strong class="tabular-nums">{{ row.value }}</strong> <span class="text-xs text-slate-500 dark:text-slate-400">/ {{ row.limit }}</span></li>
            </ul>
            <div v-if="isAdminUser" class="border-t border-slate-200 pt-4 dark:border-slate-700">
              <p class="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300">{{ copy.setPlan }}</p>
              <div class="flex flex-wrap items-end gap-2">
                <AppInput v-model="planTargetUser" :label="copy.userId" />
                <AppSelect v-model="planTargetPlan" :label="copy.plan" class="[&>span:first-child]:sr-only">
                  <option value="free">free</option>
                  <option value="pro">pro</option>
                  <option value="max">max</option>
                </AppSelect>
                <AppButton size="sm" variant="secondary" :loading="planBusy" @click="assignPlan">{{ copy.assign }}</AppButton>
              </div>
              <p v-if="planAssigned" role="status" class="mt-2 text-sm text-emerald-700 dark:text-emerald-300">{{ copy.assigned }}</p>
            </div>
          </div>
        </StateBlock>
      </AppCard>

      <AppCard label="signer-api-keys" :title="copy.signer">
        <p class="text-sm text-slate-600 dark:text-slate-300">{{ copy.signerHint }}</p>
        <div class="mt-3 flex flex-wrap items-end gap-2">
          <AppInput v-model="keyLabel" :label="copy.keyLabel" />
          <AppButton size="sm" variant="secondary" icon="key" :loading="keyBusy" @click="createKey">{{ copy.createKey }}</AppButton>
        </div>
        <div v-if="createdKey" class="mt-3 rounded-lg border border-amber-200 bg-amber-50 p-3 dark:border-amber-900 dark:bg-amber-950" role="alert">
          <p class="text-sm font-semibold text-amber-900 dark:text-amber-100">{{ copy.keyOnce }}</p>
          <p class="mt-1 break-all font-mono text-xs text-amber-900 select-text dark:text-amber-100">{{ createdKey.key }}</p>
        </div>
        <StateBlock :loading="keysPending" :error="keysFailed" :retry="true" @retry="refetchKeys">
          <ul v-if="apiKeys.length" class="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="apiKey in apiKeys" :key="apiKey.id" class="flex flex-wrap items-center gap-3 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ apiKey.label }}</p>
                <p class="mt-0.5 font-mono text-xs text-slate-500 dark:text-slate-400">{{ apiKey.prefix }}… · {{ formatDateTime(apiKey.createdAt, locale) }}<template v-if="apiKey.lastUsedAt"> · {{ copy.lastUsed }} {{ formatDateTime(apiKey.lastUsedAt, locale) }}</template></p>
              </div>
              <AppButton size="sm" variant="ghost" icon="ban" :loading="keyBusyId === apiKey.id" @click="revokeKey(apiKey.id)">{{ copy.revokeKey }}</AppButton>
            </li>
          </ul>
          <p v-else class="mt-3 text-sm text-slate-500 dark:text-slate-400">{{ copy.noKeys }}</p>
        </StateBlock>
        <p v-if="keyFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
      </AppCard>

      <AppCard label="data-backups" :title="copy.backups">
        <div class="flex flex-wrap items-end gap-2">
          <AppButton size="sm" variant="secondary" @click="downloadExport">{{ copy.export }}</AppButton>
          <AppInput v-model="backupName" :label="copy.backupName" />
          <AppButton size="sm" variant="primary" :loading="backupBusy === 'create'" @click="createBackup">{{ copy.createBackup }}</AppButton>
        </div>
        <StateBlock :loading="backupsPending" :error="backupsFailed" :retry="true" @retry="refetchBackups">
          <ul v-if="backups.length" class="mt-4 divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="backup in backups" :key="backup.id" class="flex flex-wrap items-center gap-3 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ backup.name }}</p>
                <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{{ formatDateTime(backup.createdAt, locale) }} · {{ backup.sizeBytes }} B · {{ backup.workspaceSync + backup.library + backup.mediaLibrary + backup.assets }} {{ copy.items }}</p>
              </div>
              <AppButton size="sm" variant="secondary" :loading="backupBusy === backup.id" @click="restoreBackup(backup.id)">{{ copy.restore }}</AppButton>
              <AppButton size="sm" variant="ghost" icon="trash" :loading="backupBusy === backup.id" @click="removeBackup(backup.id)">{{ t('states.confirm') }}</AppButton>
            </li>
          </ul>
          <p v-else class="mt-3 text-sm text-slate-500 dark:text-slate-400">{{ copy.noBackups }}</p>
        </StateBlock>
        <p v-if="backupNote" role="status" class="mt-2 text-sm text-emerald-700 dark:text-emerald-300">{{ backupNote }}</p>
        <p v-if="backupFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
      </AppCard>

      <AppCard label="notifications" :title="copy.notifications">
        <div class="flex flex-wrap items-center gap-2">
          <AppButton size="sm" variant="secondary" :loading="notesBusy" @click="markAllNotesRead">{{ copy.markAllRead }}</AppButton>
          <span v-if="unreadCount" class="text-xs text-slate-500 dark:text-slate-400">{{ unreadCount }} {{ copy.unread }}</span>
        </div>
        <StateBlock :loading="notesPending" :error="notesFailed" :retry="true" @retry="refetchNotes">
          <ul v-if="notes.length" class="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="note in notes" :key="note.id" class="flex flex-wrap items-center gap-3 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold" :class="note.isRead ? 'text-slate-500 dark:text-slate-400' : 'text-slate-900 dark:text-white'">{{ note.title }}</p>
                <p v-if="note.body" class="mt-0.5 break-words text-sm text-slate-600 dark:text-slate-300">{{ note.body }}</p>
                <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{{ note.kind }} · {{ formatDateTime(note.createdAt, locale) }}</p>
              </div>
              <AppButton v-if="!note.isRead" size="sm" variant="ghost" :loading="notesBusyId === note.id" @click="markNoteRead(note.id)">{{ copy.markRead }}</AppButton>
            </li>
          </ul>
          <p v-else class="mt-3 text-sm text-slate-500 dark:text-slate-400">{{ copy.noNotes }}</p>
        </StateBlock>
      </AppCard>

      <AppCard label="danger-zone" :title="copy.danger">
        <p class="text-sm text-slate-600 dark:text-slate-300">{{ copy.dangerHint }}</p>
        <div class="mt-3 flex flex-wrap items-end gap-2">
          <AppInput v-model="deletePassword" :label="t('auth.password')" type="password" autocomplete="current-password" />
          <AppButton size="sm" variant="secondary" :loading="deleting" @click="deleteMe">{{ copy.deleteAccount }}</AppButton>
        </div>
        <p v-if="deleteFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ copy.deleteFailed }}</p>
      </AppCard>

      <AppCard label="set-username" :title="t('auth.setUsername')">
        <form class="flex flex-col gap-3 sm:flex-row sm:items-end" @submit.prevent="saveUsername">
          <AppInput v-model="username" :label="t('auth.username')" type="text" autocomplete="username" class="flex-1" />
          <AppButton type="submit" variant="secondary" :loading="savingUsername">{{ t('auth.setUsername') }}</AppButton>
        </form>
        <p class="mt-2 text-xs leading-5 text-slate-600 dark:text-slate-300">{{ t('auth.usernameNote') }}</p>
        <p v-if="usernameFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
        <p v-if="usernameSaved" role="status" class="mt-2 text-sm text-green-700 dark:text-green-300">{{ t('auth.usernameSaved') }}</p>
      </AppCard>
    </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import { isCloudAdmin, type LinkedProvider, type AppNotification, type CreatedSignerApiKey, type PlanView, type SignerApiKey, type StoredBackup } from '../api/types'
import { useSession } from '../queries/session'
import { formatDateTime } from '../utils/format'
import StateBlock from '../components/StateBlock.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppInput from '../components/ui/AppInput.vue'
import AppSelect from '../components/ui/AppSelect.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Gestiona tu identidad y las formas de acceder a Cloud.', profile: 'Tu perfil', access: 'Acceso y seguridad',
  accessHint: 'Revisa tus métodos vinculados y el identificador de tu cuenta.', noProviders: 'No hay métodos vinculados para mostrar.',
  plan: 'Plan y uso', currentPlan: 'Plan actual:', setPlan: 'Asignar plan (solo administradores)', userId: 'ID de usuario', assign: 'Asignar', assigned: 'Plan asignado.',
  signer: 'Claves del firmador LIVE', signerHint: 'Claves por usuario para los endpoints del firmador dentro de Cloud (/api/v3/signer/*). Tu sesión también funciona como token. Ninguna guarda una sesión de TikTok.',
  keyLabel: 'Etiqueta de la clave', createKey: 'Crear clave', keyOnce: 'Guarda esta clave ahora: se muestra una sola vez.', lastUsed: 'último uso:', revokeKey: 'Revocar', noKeys: 'Aún no hay claves.',
  backups: 'Datos y respaldos', export: 'Exportar mis datos (JSON)', backupName: 'Nombre del respaldo', createBackup: 'Crear respaldo',
  restore: 'Restaurar', noBackups: 'Aún no hay respaldos guardados.', items: 'elementos',
  notifications: 'Notificaciones', markAllRead: 'Marcar todas como leídas', markRead: 'Marcar leída', unread: 'sin leer', noNotes: 'Sin notificaciones.',
  danger: 'Zona de peligro', dangerHint: 'Elimina tu cuenta Cloud tras despejar bloqueos (roles y membresías). Las cuentas solo sociales necesitan una contraseña primero.',
  deleteAccount: 'Eliminar cuenta', deleteFailed: 'No se pudo eliminar la cuenta. Revisa bloqueos y contraseña.',
} : {
  description: 'Manage your identity and the ways you access Cloud.', profile: 'Your profile', access: 'Access and security',
  accessHint: 'Review linked sign-in methods and your account identifier.', noProviders: 'No linked sign-in methods to display.',
  plan: 'Plan & usage', currentPlan: 'Current plan:', setPlan: 'Assign plan (admins only)', userId: 'User ID', assign: 'Assign', assigned: 'Plan assigned.',
  signer: 'LIVE signer API keys', signerHint: 'Per-user keys for the signer endpoints inside Cloud (/api/v3/signer/*). Your session token works too. No key stores a TikTok session.',
  keyLabel: 'Key label', createKey: 'Create key', keyOnce: 'Save this key now: it is shown only once.', lastUsed: 'last used:', revokeKey: 'Revoke', noKeys: 'No keys yet.',
  backups: 'Data & backups', export: 'Export my data (JSON)', backupName: 'Backup name', createBackup: 'Create backup',
  restore: 'Restore', noBackups: 'No stored backups yet.', items: 'items',
  notifications: 'Notifications', markAllRead: 'Mark all read', markRead: 'Mark read', unread: 'unread', noNotes: 'No notifications.',
  danger: 'Danger zone', dangerHint: 'Deletes your Cloud account once blockers (roles and memberships) clear. Social-only accounts need a password first.',
  deleteAccount: 'Delete account', deleteFailed: 'Could not delete the account. Check blockers and password.',
})
const { data: me, isPending, error, refetch } = useSession()

const providers = ref<LinkedProvider[] | null>(null)
const providersPending = ref(false)
const providersFailed = ref(false)
const confirming = ref<string | null>(null)
const unlinking = ref<string | null>(null)
const unlinkFailed = ref(false)

async function refetchProviders() {
  providersPending.value = true
  providersFailed.value = false
  unlinkFailed.value = false
  confirming.value = null
  try {
    providers.value = await api.linkedProviders()
  } catch {
    providersFailed.value = true
  } finally {
    providersPending.value = false
  }
}

async function unlink(providerId: string) {
  if (unlinking.value) return
  unlinking.value = providerId
  unlinkFailed.value = false
  try {
    await api.unlinkProvider(providerId)
    await refetchProviders()
  } catch {
    unlinkFailed.value = true
  } finally {
    unlinking.value = null
  }
}

const username = ref('')
const savingUsername = ref(false)
const usernameFailed = ref(false)
const usernameSaved = ref(false)

async function saveUsername() {
  if (savingUsername.value) return
  savingUsername.value = true
  usernameFailed.value = false
  usernameSaved.value = false
  try {
    await api.setUsername(username.value.trim())
    usernameSaved.value = true
  } catch {
    usernameFailed.value = true
  } finally {
    savingUsername.value = false
  }
}

const isAdminUser = computed(() => isCloudAdmin(me.value))
const plan = ref<PlanView | null>(null)
const planPending = ref(false)
const planFailed = ref(false)
const planTargetUser = ref('')
const planTargetPlan = ref('free')
const planBusy = ref(false)
const planAssigned = ref(false)

async function refetchPlan() {
  planPending.value = true
  planFailed.value = false
  try {
    plan.value = await api.myPlan()
  } catch {
    planFailed.value = true
  } finally {
    planPending.value = false
  }
}
const usageRows = computed(() => plan.value ? [
  { label: 'Workspace', value: plan.value.usage.records, limit: plan.value.limits.maxRecords },
  { label: 'Assets', value: plan.value.usage.assets, limit: plan.value.limits.maxAssets },
  { label: 'Overlays', value: plan.value.usage.overlays, limit: plan.value.limits.maxOverlays },
  { label: 'Backups', value: plan.value.usage.backups, limit: plan.value.limits.maxBackups },
] : [])

async function assignPlan() {
  planBusy.value = true
  planAssigned.value = false
  try {
    await api.setAccountPlan(planTargetUser.value.trim(), planTargetPlan.value)
    planAssigned.value = true
  } catch {
    planFailed.value = true
  } finally {
    planBusy.value = false
  }
}

const apiKeys = ref<SignerApiKey[]>([])
const keysPending = ref(false)
const keysFailed = ref(false)
const keyLabel = ref('')
const keyBusy = ref(false)
const keyBusyId = ref<string | null>(null)
const keyFailed = ref(false)
const createdKey = ref<CreatedSignerApiKey | null>(null)
async function refetchKeys() {
  keysPending.value = true
  keysFailed.value = false
  try {
    apiKeys.value = (await api.signerApiKeys()).items
  } catch {
    keysFailed.value = true
  } finally {
    keysPending.value = false
  }
}
async function createKey() {
  keyBusy.value = true
  keyFailed.value = false
  createdKey.value = null
  try {
    createdKey.value = await api.createSignerApiKey(keyLabel.value.trim() || 'default')
    keyLabel.value = ''
    await refetchKeys()
  } catch {
    keyFailed.value = true
  } finally {
    keyBusy.value = false
  }
}
async function revokeKey(id: string) {
  keyBusyId.value = id
  keyFailed.value = false
  try {
    await api.revokeSignerApiKey(id)
    await refetchKeys()
  } catch {
    keyFailed.value = true
  } finally {
    keyBusyId.value = null
  }
}

const backups = ref<StoredBackup[]>([])
const backupsPending = ref(false)
const backupsFailed = ref(false)
const backupName = ref('')
const backupBusy = ref<string | null>(null)
const backupNote = ref('')
const backupFailed = ref(false)

async function refetchBackups() {
  backupsPending.value = true
  backupsFailed.value = false
  try {
    backups.value = (await api.backups()).items
  } catch {
    backupsFailed.value = true
  } finally {
    backupsPending.value = false
  }
}
function downloadJson(filename: string, value: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = filename
  anchor.click()
  URL.revokeObjectURL(url)
}
async function downloadExport() {
  backupFailed.value = false
  try {
    downloadJson('tiktools-cloud-export.json', await api.accountExport())
  } catch {
    backupFailed.value = true
  }
}
async function createBackup() {
  backupBusy.value = 'create'
  backupFailed.value = false
  backupNote.value = ''
  try {
    await api.createBackup(backupName.value.trim() || 'manual-backup')
    await refetchBackups()
    await refetchPlan()
  } catch {
    backupFailed.value = true
  } finally {
    backupBusy.value = null
  }
}
async function restoreBackup(id: string) {
  backupBusy.value = id
  backupFailed.value = false
  backupNote.value = ''
  try {
    await api.restoreBackup(id, 'replace', false)
    backupNote.value = copy.value.restore
    await refetchBackups()
  } catch {
    backupFailed.value = true
  } finally {
    backupBusy.value = null
  }
}
async function removeBackup(id: string) {
  backupBusy.value = id
  backupFailed.value = false
  try {
    await api.deleteBackup(id)
    await refetchBackups()
  } catch {
    backupFailed.value = true
  } finally {
    backupBusy.value = null
  }
}


const notes = ref<AppNotification[]>([])
const notesPending = ref(false)
const notesFailed = ref(false)
const notesBusy = ref(false)
const notesBusyId = ref<string | null>(null)
const unreadCount = computed(() => notes.value.filter((n) => !n.isRead).length)

async function refetchNotes() {
  notesPending.value = true
  notesFailed.value = false
  try {
    notes.value = (await api.notifications()).items
  } catch {
    notesFailed.value = true
  } finally {
    notesPending.value = false
  }
}

async function markNoteRead(id: string) {
  notesBusyId.value = id
  try {
    await api.markNotificationRead(id)
    await refetchNotes()
  } catch {
    notesFailed.value = true
  } finally {
    notesBusyId.value = null
  }
}

async function markAllNotesRead() {
  notesBusy.value = true
  try {
    await api.markAllNotificationsRead()
    await refetchNotes()
  } catch {
    notesFailed.value = true
  } finally {
    notesBusy.value = false
  }
}

const deletePassword = ref('')
const deleting = ref(false)
const deleteFailed = ref(false)
const router = useRouter()
async function deleteMe() {
  deleting.value = true
  deleteFailed.value = false
  try {
    await api.deleteAccount(deletePassword.value)
    await router.replace('/login')
  } catch {
    deleteFailed.value = true
  } finally {
    deleting.value = false
  }
}

onMounted(() => {
  void refetchProviders()
  void refetchPlan()
  void refetchBackups()
  void refetchKeys()
  void refetchNotes()
})
</script>
