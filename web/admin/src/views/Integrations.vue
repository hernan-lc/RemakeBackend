<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.integrations')" :description="copy.description" />
    <StateBlock :loading="isPending" :error="!!error" :retry="true" @retry="refetch">
      <div class="grid items-start gap-5 xl:grid-cols-2">
        <AppCard label="integration-connect">
          <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.newConnection }}</h2>
          <p v-if="providers.length === 0" class="mt-2 text-sm text-slate-500 dark:text-slate-400">{{ copy.noProviders }}</p>
          <form v-else class="mt-3 flex flex-wrap items-end gap-2" @submit.prevent="connect">
            <AppSelect v-model="provider" :label="copy.provider" class="[&>span:first-child]:sr-only">
              <option v-for="p in providers" :key="p.id" :value="p.id">{{ p.id }}</option>
            </AppSelect>
            <AppInput v-model="label" :label="copy.label" />
            <AppButton type="submit" size="sm" variant="primary" icon="plus" :loading="busy === 'connect'">{{ copy.connect }}</AppButton>
          </form>
          <div v-if="created" class="mt-4 rounded-lg border border-amber-200 bg-amber-50 p-3 dark:border-amber-900 dark:bg-amber-950" role="alert">
            <p class="text-sm font-semibold text-amber-900 dark:text-amber-100">{{ copy.secretOnce }}</p>
            <p class="mt-1 break-all font-mono text-xs text-amber-900 dark:text-amber-100">{{ created.secret }}</p>
            <p class="mt-1 break-all font-mono text-[11px] text-amber-800 dark:text-amber-200">{{ created.deliveryPath }}</p>
          </div>
        </AppCard>

        <AppCard v-if="connections.length" :padded="false" label="integration-connections">
          <ul class="divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="conn in connections" :key="conn.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ conn.label }}</p>
                <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{{ conn.provider }} · {{ formatDateTime(conn.createdAt, locale) }}</p>
              </div>
              <AppBadge :tone="conn.status === 'active' ? 'success' : 'neutral'">{{ conn.status }}</AppBadge>
              <AppButton size="sm" variant="secondary" @click="loadEvents(conn.id)">{{ copy.events }}</AppButton>
              <AppButton size="sm" variant="ghost" icon="ban" :loading="busy === conn.id" @click="revoke(conn.id)">{{ copy.revoke }}</AppButton>
            </li>
          </ul>
        </AppCard>
        <EmptyState v-else :title="t('states.empty')" icon="plug" />
      </div>

      <AppCard v-if="eventsFor" label="integration-events" class="mt-5">
        <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.events }}</h2>
        <StateBlock :loading="eventsPending" :error="!!eventsError" :retry="true" @retry="refetchEvents">
          <ul v-if="events.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="event in events" :key="event.deliveryId" class="py-3">
              <p class="text-xs text-slate-500 dark:text-slate-400">{{ formatDateTime(event.receivedAt, locale) }} · <span class="font-mono">{{ event.deliveryId }}</span></p>
              <pre class="scroll-thin mt-1 max-h-48 overflow-auto rounded-lg bg-slate-50 p-2 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">{{ JSON.stringify(event.payload, null, 2) }}</pre>
            </li>
          </ul>
          <p v-else class="mt-2 text-sm text-slate-500 dark:text-slate-400">{{ t('states.empty') }}</p>
        </StateBlock>
      </AppCard>
      <p v-if="failed" role="alert" class="mt-3 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
    </StateBlock>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { api } from '../api/client'
import { formatDateTime } from '../utils/format'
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
  description: 'Webhooks entrantes firmados. El secreto se muestra una sola vez; solo su forma sellada se guarda en el servidor.',
  newConnection: 'Nueva conexión', noProviders: 'Ningún proveedor publicado en esta instancia (falta INTEGRATION_SECRET_KEY).',
  provider: 'Proveedor', label: 'Etiqueta', connect: 'Conectar', secretOnce: 'Guarda este secreto ahora: no se volverá a mostrar.',
  events: 'Eventos', revoke: 'Revocar',
} : {
  description: 'Signed inbound webhooks. The secret is shown once; only its sealed form is stored server-side.',
  newConnection: 'New connection', noProviders: 'No provider published on this instance (INTEGRATION_SECRET_KEY is missing).',
  provider: 'Provider', label: 'Label', connect: 'Connect', secretOnce: 'Save this secret now: it will not be shown again.',
  events: 'Events', revoke: 'Revoke',
})

const provider = ref('webhook')
const label = ref('')
const created = ref<{ secret: string; deliveryPath: string } | null>(null)
const busy = ref<string | null>(null)
const failed = ref(false)
const eventsFor = ref<string | null>(null)
const queryClient = useQueryClient()

const providersQuery = useQuery({ queryKey: ['integrations', 'providers'], queryFn: () => api.integrationProviders() })
const providers = computed(() => providersQuery.data.value?.providers ?? [])
const connectionsQuery = useQuery({ queryKey: ['integrations', 'connections'], queryFn: () => api.integrationConnections() })
const connections = computed(() => connectionsQuery.data.value?.items ?? [])
const isPending = computed(() => providersQuery.isPending.value || connectionsQuery.isPending.value)
const error = computed(() => providersQuery.error.value ?? connectionsQuery.error.value)
function refetch() {
  void providersQuery.refetch()
  void connectionsQuery.refetch()
}

const eventsQuery = useQuery({
  queryKey: computed(() => ['integrations', eventsFor.value, 'events']),
  queryFn: () => api.integrationEvents(eventsFor.value ?? ''),
  enabled: computed(() => eventsFor.value !== null),
})
const events = computed(() => eventsQuery.data.value?.items ?? [])
const eventsPending = computed(() => eventsQuery.isPending.value)
const eventsError = computed(() => eventsQuery.error.value)
const refetchEvents = () => eventsQuery.refetch()

function loadEvents(id: string) {
  eventsFor.value = id
}

async function connect() {
  busy.value = 'connect'
  failed.value = false
  created.value = null
  try {
    created.value = await api.connectIntegration(provider.value, label.value.trim())
    await queryClient.invalidateQueries({ queryKey: ['integrations', 'connections'] })
  } catch {
    failed.value = true
  } finally {
    busy.value = null
  }
}

async function revoke(id: string) {
  busy.value = id
  failed.value = false
  try {
    await api.revokeIntegration(id)
    await queryClient.invalidateQueries({ queryKey: ['integrations'] })
  } catch {
    failed.value = true
  } finally {
    busy.value = null
  }
}
</script>
