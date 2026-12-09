<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.registry')" :description="copy.description" />
    <StateBlock :loading="isPending" :error="!!error && !forbidden" :retry="true" @retry="refetch">
      <AppNotice v-if="forbidden" tone="warn">{{ t('errors.notAdmin') }}</AppNotice>
      <template v-else>
        <p class="text-sm text-slate-600 dark:text-slate-300">
          {{ copy.current }}:
          <strong>{{ data?.currentGeneration ?? copy.none }}</strong>
        </p>
        <AppCard v-if="items.length" :padded="false" label="registry-generations" class="mt-3">
          <div class="scroll-thin overflow-x-auto">
            <table class="w-full text-left text-sm">
              <thead class="border-b border-slate-200 bg-slate-50 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:bg-slate-800 dark:text-slate-400">
                <tr>
                  <th scope="col" class="px-4 py-2.5">{{ copy.generation }}</th>
                  <th scope="col" class="px-4 py-2.5">{{ copy.status }}</th>
                  <th scope="col" class="px-4 py-2.5">{{ copy.releases }}</th>
                  <th scope="col" class="px-4 py-2.5">{{ copy.created }}</th>
                  <th scope="col" class="px-4 py-2.5">{{ copy.activated }}</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-100 dark:divide-slate-800">
                <tr v-for="gen in items" :key="gen.id" class="transition-colors hover:bg-slate-50 dark:hover:bg-slate-800/50">
                  <td class="px-4 py-2.5 tabular-nums font-semibold text-slate-900 dark:text-white">{{ gen.generation }}</td>
                  <td class="px-4 py-2.5"><AppBadge :tone="gen.status === 'active' ? 'success' : 'neutral'">{{ gen.status }}</AppBadge></td>
                  <td class="px-4 py-2.5 tabular-nums">{{ gen.releaseCount }} <span class="text-xs text-slate-400">({{ gen.fileCount }} {{ copy.files }})</span></td>
                  <td class="px-4 py-2.5 text-xs tabular-nums text-slate-600 dark:text-slate-400">{{ formatDateTime(gen.createdAt, locale) }}</td>
                  <td class="px-4 py-2.5 text-xs tabular-nums text-slate-600 dark:text-slate-400">{{ gen.activatedAt ? formatDateTime(gen.activatedAt, locale) : '—' }}<span v-if="gen.activatedBy" class="block text-slate-400">{{ gen.activatedBy }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </AppCard>
        <EmptyState v-else :title="copy.empty" icon="database" />
        <p class="mt-3 text-xs text-slate-500 dark:text-slate-400">{{ copy.operatorNote }}</p>
      </template>
    </StateBlock>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useQuery } from '@tanstack/vue-query'
import { ApiError, api } from '../api/client'
import { isCloudAdmin } from '../api/types'
import { useSession } from '../queries/session'
import { formatDateTime } from '../utils/format'
import StateBlock from '../components/StateBlock.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppNotice from '../components/ui/AppNotice.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Generaciones firmadas del registro publicadas por esta instancia. Promocionar y revertir siguen siendo comandos de operador.',
  current: 'Generación activa', none: 'ninguna', generation: 'Generación', status: 'Estado', releases: 'Releases', files: 'archivos',
  created: 'Creada', activated: 'Activada', empty: 'Aún no hay generaciones publicadas.',
  operatorNote: 'Las promociones y reversiones se ejecutan con comandos cloud-api verificados contra el material de confianza; este panel solo lee.',
} : {
  description: 'Signed registry generations published by this instance. Promotion and rollback remain operator commands.',
  current: 'Active generation', none: 'none', generation: 'Generation', status: 'Status', releases: 'Releases', files: 'files',
  created: 'Created', activated: 'Activated', empty: 'No generations published yet.',
  operatorNote: 'Promotions and rollbacks run as verified cloud-api commands against the trust material; this panel is read-only.',
})

const { data: me } = useSession()
const isAdmin = computed(() => isCloudAdmin(me.value))
const { data, isPending, error, refetch } = useQuery({
  queryKey: ['admin', 'registry', 'generations'],
  queryFn: () => api.registryGenerations(),
  enabled: isAdmin,
})
const items = computed(() => data.value?.items ?? [])
const forbidden = computed(() => !isAdmin.value || (error.value instanceof ApiError && error.value.status === 403))
</script>
