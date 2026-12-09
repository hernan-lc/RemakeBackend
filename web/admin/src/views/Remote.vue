<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.remote')" :description="copy.description" />
    <StateBlock :loading="hostsPending" :error="!!hostsError" :retry="true" @retry="refetchHosts">
      <form class="mb-5 flex flex-wrap items-end gap-2" @submit.prevent="createHost">
        <AppInput v-model="newHostName" :label="copy.hostName" />
        <AppButton type="submit" size="sm" variant="primary" icon="plus" :loading="creatingHost">{{ copy.createHost }}</AppButton>
      </form>
      <div class="grid items-start gap-5 xl:grid-cols-2">
        <AppCard v-if="hosts.length" :padded="false" label="remote-hosts">
          <ul class="divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="host in hosts" :key="host.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ host.name }}</p>
                <p class="mt-0.5 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">{{ host.id }}</p>
              </div>
              <AppBadge :tone="host.online ? 'success' : 'neutral'">{{ host.online ? copy.online : copy.offline }}</AppBadge>
              <AppButton size="sm" variant="secondary" @click="selectHost(host.id)">{{ copy.manage }}</AppButton>
            </li>
          </ul>
        </AppCard>
        <EmptyState v-else :title="t('states.empty')" icon="radio" />

        <div v-if="selectedHostId" class="flex flex-col gap-4">
          <AppCard label="remote-grants">
            <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.grants }}</h2>
            <StateBlock :loading="grantsPending" :error="!!grantsError" :retry="true" @retry="refetchGrants">
              <ul v-if="grants.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
                <li v-for="(grant, i) in grants" :key="pick(grant, 'id') || i" class="flex flex-wrap items-center gap-2 py-2 text-sm">
                  <span class="break-all font-mono text-xs">{{ truncate(pick(grant, 'id')) }}</span>
                  <AppBadge tone="neutral">{{ pick(grant, 'role') || pick(grant, 'status') || '—' }}</AppBadge>
                  <span class="flex-1" />
                  <AppButton size="sm" variant="ghost" icon="ban" :loading="busy === pick(grant, 'id')" @click="revokeGrant(pick(grant, 'id'))">{{ copy.revoke }}</AppButton>
                </li>
              </ul>
              <p v-else class="mt-2 text-sm text-slate-500 dark:text-slate-400">{{ t('states.empty') }}</p>
            </StateBlock>
          </AppCard>
          <AppCard label="remote-sessions">
            <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.sessions }}</h2>
            <StateBlock :loading="sessionsPending" :error="!!sessionsError" :retry="true" @retry="refetchSessions">
              <ul v-if="sessions.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
                <li v-for="(session, i) in sessions" :key="pick(session, 'id') || i" class="flex flex-wrap items-center gap-2 py-2 text-sm">
                  <span class="break-all font-mono text-xs">{{ truncate(pick(session, 'id')) }}</span>
                  <AppBadge tone="neutral">{{ pick(session, 'status') || pick(session, 'role') || '—' }}</AppBadge>
                  <span class="flex-1" />
                  <AppButton size="sm" variant="ghost" icon="ban" :loading="busy === pick(session, 'id')" @click="revokeSession(pick(session, 'id'))">{{ copy.revoke }}</AppButton>
                </li>
              </ul>
              <p v-else class="mt-2 text-sm text-slate-500 dark:text-slate-400">{{ t('states.empty') }}</p>
            </StateBlock>
          </AppCard>
          <AppCard label="remote-invitations">
            <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.invitations }}</h2>
            <form class="mt-3 flex flex-wrap items-end gap-2" @submit.prevent="createInvitation">
              <AppSelect v-model="inviteRole" :label="copy.role" class="[&>span:first-child]:sr-only">
                <option value="observer">observer</option>
                <option value="moderator">moderator</option>
                <option value="automationEditor">automationEditor</option>
              </AppSelect>
              <AppButton type="submit" size="sm" variant="primary" icon="plus" :loading="creatingInvite">{{ copy.createInvite }}</AppButton>
            </form>
            <div v-if="createdInvite" class="mt-3 rounded-lg border border-amber-200 bg-amber-50 p-3 dark:border-amber-900 dark:bg-amber-950" role="alert">
              <p class="text-sm font-semibold text-amber-900 dark:text-amber-100">{{ copy.inviteOnce }}</p>
              <p class="mt-1 break-all font-mono text-xs text-amber-900 select-text dark:text-amber-100">{{ createdInvite.token }}</p>
            </div>
            <StateBlock :loading="invitationsPending" :error="!!invitationsError" :retry="true" @retry="refetchInvitations">
              <ul v-if="invitations.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
                <li v-for="(inv, i) in invitations" :key="pick(inv, 'id') || i" class="flex flex-wrap items-center gap-2 py-2 text-sm">
                  <span class="break-all font-mono text-xs">{{ truncate(pick(inv, 'id')) }}</span>
                  <AppBadge tone="neutral">{{ pick(inv, 'status') || '—' }}</AppBadge>
                  <span class="flex-1" />
                  <AppButton size="sm" variant="ghost" icon="ban" :loading="busy === pick(inv, 'id')" @click="revokeInvitation(pick(inv, 'id'))">{{ copy.revoke }}</AppButton>
                </li>
              </ul>
              <p v-else class="mt-2 text-sm text-slate-500 dark:text-slate-400">{{ t('states.empty') }}</p>
            </StateBlock>
          </AppCard>
        </div>
      </div>

      <AppCard class="mt-5" label="remote-devices">
        <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.devices }}</h2>
        <StateBlock :loading="devicesPending" :error="!!devicesError" :retry="true" @retry="refetchDevices">
          <ul v-if="devices.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="(device, i) in devices" :key="pick(device, 'id') || i" class="flex flex-wrap items-center gap-2 py-2 text-sm">
              <span class="font-medium text-slate-900 dark:text-white">{{ pick(device, 'label') || pick(device, 'kind') || copy.device }}</span>
              <span class="break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">{{ truncate(pick(device, 'id')) }}</span>
              <AppBadge tone="neutral">{{ pick(device, 'status') || '—' }}</AppBadge>
              <span class="flex-1" />
              <AppButton size="sm" variant="ghost" icon="ban" :loading="busy === pick(device, 'id')" @click="revokeDevice(pick(device, 'id'))">{{ copy.revoke }}</AppButton>
            </li>
          </ul>
          <p v-else class="mt-2 text-sm text-slate-500 dark:text-slate-400">{{ t('states.empty') }}</p>
        </StateBlock>
      </AppCard>
      <p v-if="actionFailed" role="alert" class="mt-3 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
    </StateBlock>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { api } from '../api/client'
import StateBlock from '../components/StateBlock.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppInput from '../components/ui/AppInput.vue'
import AppSelect from '../components/ui/AppSelect.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Tus equipos, dispositivos, invitaciones, permisos y sesiones de control remoto. El anfitrión vuelve a evaluar cada permiso al ejecutar.',
  online: 'en línea', offline: 'sin conexión', manage: 'Gestionar', grants: 'Permisos', sessions: 'Sesiones',
  invitations: 'Invitaciones', devices: 'Dispositivos', device: 'Dispositivo', revoke: 'Revocar',
  hostName: 'Nombre del equipo', createHost: 'Crear equipo', role: 'Rol', createInvite: 'Crear invitación',
  inviteOnce: 'Guarda este token ahora: se muestra una sola vez. La invitación no aprueba nada; el propietario decide.',
} : {
  description: 'Your teams, devices, invitations, grants and remote-control sessions. The host re-evaluates every permission at execution.',
  online: 'online', offline: 'offline', manage: 'Manage', grants: 'Grants', sessions: 'Sessions',
  invitations: 'Invitations', devices: 'Devices', device: 'Device', revoke: 'Revoke',
  hostName: 'Team name', createHost: 'Create team', role: 'Role', createInvite: 'Create invitation',
  inviteOnce: 'Save this token now: it is shown once. Inviting grants nothing; the owner decides.',
})

const selectedHostId = ref<string | null>(null)
const busy = ref<string | null>(null)
const actionFailed = ref(false)
const queryClient = useQueryClient()

const hostsQuery = useQuery({ queryKey: ['remote', 'hosts'], queryFn: () => api.remoteHosts() })
const hosts = computed(() => hostsQuery.data.value?.items ?? [])
const hostsPending = computed(() => hostsQuery.isPending.value)
const hostsError = computed(() => hostsQuery.error.value)
const refetchHosts = () => hostsQuery.refetch()

const devicesQuery = useQuery({ queryKey: ['remote', 'devices'], queryFn: () => api.remoteDevices() })
const devices = computed(() => devicesQuery.data.value?.items ?? [])
const devicesPending = computed(() => devicesQuery.isPending.value)
const devicesError = computed(() => devicesQuery.error.value)
const refetchDevices = () => devicesQuery.refetch()

const grantsQuery = useQuery({
  queryKey: computed(() => ['remote', selectedHostId.value, 'grants']),
  queryFn: () => api.remoteGrants(selectedHostId.value ?? ''),
  enabled: computed(() => selectedHostId.value !== null),
})
const grants = computed(() => grantsQuery.data.value?.items ?? [])
const grantsPending = computed(() => grantsQuery.isPending.value)
const grantsError = computed(() => grantsQuery.error.value)
const refetchGrants = () => grantsQuery.refetch()

const sessionsQuery = useQuery({
  queryKey: computed(() => ['remote', selectedHostId.value, 'sessions']),
  queryFn: () => api.remoteSessions(selectedHostId.value ?? ''),
  enabled: computed(() => selectedHostId.value !== null),
})
const sessions = computed(() => sessionsQuery.data.value?.items ?? [])
const sessionsPending = computed(() => sessionsQuery.isPending.value)
const sessionsError = computed(() => sessionsQuery.error.value)
const refetchSessions = () => sessionsQuery.refetch()

const invitationsQuery = useQuery({
  queryKey: computed(() => ['remote', selectedHostId.value, 'invitations']),
  queryFn: () => api.remoteInvitations(selectedHostId.value ?? ''),
  enabled: computed(() => selectedHostId.value !== null),
})
const invitations = computed(() => invitationsQuery.data.value?.items ?? [])
const invitationsPending = computed(() => invitationsQuery.isPending.value)
const invitationsError = computed(() => invitationsQuery.error.value)
const refetchInvitations = () => invitationsQuery.refetch()


const newHostName = ref('')
const creatingHost = ref(false)
const inviteRole = ref('observer')
const creatingInvite = ref(false)
const createdInvite = ref<{ token: string } | null>(null)

async function createHost() {
  creatingHost.value = true
  actionFailed.value = false
  try {
    const host = await api.createRemoteHost(newHostName.value.trim())
    newHostName.value = ''
    await queryClient.invalidateQueries({ queryKey: ['remote'] })
    if (host?.id) selectedHostId.value = host.id
  } catch {
    actionFailed.value = true
  } finally {
    creatingHost.value = false
  }
}

async function createInvitation() {
  if (!selectedHostId.value) return
  creatingInvite.value = true
  actionFailed.value = false
  createdInvite.value = null
  try {
    createdInvite.value = await api.createRemoteInvitation(selectedHostId.value, inviteRole.value)
    await queryClient.invalidateQueries({ queryKey: ['remote'] })
  } catch {
    actionFailed.value = true
  } finally {
    creatingInvite.value = false
  }
}

function pick(row: Record<string, unknown>, key: string): string {
  const value = row[key]
  return typeof value === 'string' ? value : typeof value === 'number' ? String(value) : ''
}
function truncate(id: string): string {
  return id.length > 18 ? `${id.slice(0, 8)}…${id.slice(-6)}` : id
}
function selectHost(id: string) {
  selectedHostId.value = id
  actionFailed.value = false
}

async function run(key: string, action: () => Promise<unknown>) {
  busy.value = key
  actionFailed.value = false
  try {
    await action()
    await queryClient.invalidateQueries({ queryKey: ['remote'] })
  } catch {
    actionFailed.value = true
  } finally {
    busy.value = null
  }
}
function revokeGrant(id: string) { if (selectedHostId.value) void run(id, () => api.revokeRemoteGrant(selectedHostId.value ?? '', id)) }
function revokeSession(id: string) { if (selectedHostId.value) void run(id, () => api.revokeRemoteSession(selectedHostId.value ?? '', id)) }
function revokeInvitation(id: string) { if (selectedHostId.value) void run(id, () => api.revokeRemoteInvitation(selectedHostId.value ?? '', id)) }
function revokeDevice(id: string) { void run(id, () => api.revokeRemoteDevice(id)) }
</script>
