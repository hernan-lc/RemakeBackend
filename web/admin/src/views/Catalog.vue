<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.catalog')" :description="copy.description" />
    <AppToolbar v-model="search" :search-label="copy.search" :refresh-label="t('states.refresh')" @refresh="refetch">
      <template #filters>
        <AppSelect v-model="kind" :label="copy.kind" class="[&>span:first-child]:sr-only">
          <option value="">{{ copy.allKinds }}</option>
          <option value="plugin">plugin</option>
          <option value="template">template</option>
          <option value="profile">profile</option>
        </AppSelect>
        <AppButton size="sm" variant="primary" icon="search" @click="applySearch">{{ copy.search }}</AppButton>
      </template>
    </AppToolbar>
    <AppCard v-if="publicOverlays.length" :padded="false" label="public-overlays" class="mt-1">
      <h2 class="border-b border-slate-200 px-4 py-3 text-sm font-semibold text-slate-900 dark:border-slate-700 dark:text-white">{{ copy.publicOverlays }}</h2>
      <ul class="divide-y divide-slate-100 dark:divide-slate-800">
        <li v-for="overlay in publicOverlays" :key="overlay.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
          <div class="min-w-0 flex-1">
            <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ overlay.title }}</p>
            <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{{ overlay.kind }} · r{{ overlay.revision }}</p>
          </div>
          <AppBadge v-if="overlay.hasScript" tone="warn">{{ copy.scripted }}</AppBadge>
          <AppButton size="sm" variant="secondary" :loading="forkingOverlay === overlay.id" @click="forkOverlay(overlay.id)">{{ copy.forkOverlay }}</AppButton>
        </li>
      </ul>
    </AppCard>
    <StateBlock :loading="isPending" :error="!!error" :retry="true" @retry="refetch">
      <AppCard v-if="items.length" :padded="false" label="catalog-items">
        <ul class="divide-y divide-slate-100 dark:divide-slate-800">
          <li v-for="item in items" :key="`${item.identity.kind}/${item.identity.id}`" class="flex flex-wrap items-center gap-3 px-4 py-3">
            <div class="min-w-0 flex-1">
              <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ item.presentation?.title || item.identity.id }}</p>
              <p class="mt-0.5 break-all font-mono text-xs text-slate-500 dark:text-slate-400">{{ item.identity.kind }} · {{ item.identity.id }}</p>
              <p v-if="item.presentation?.summary" class="mt-1 line-clamp-2 text-sm text-slate-600 dark:text-slate-300">{{ item.presentation.summary }}</p>
            </div>
            <AppBadge tone="neutral">{{ item.identity.kind }}</AppBadge>
            <AppButton
              v-if="item.identity.kind === 'template' || item.identity.kind === 'profile'"
              size="sm"
              variant="secondary"
              :loading="forking === item.identity.id"
              @click="fork(item)"
            >{{ copy.fork }}</AppButton>
          </li>
        </ul>
      </AppCard>
      <EmptyState v-else :title="t('states.empty')" icon="catalog" />
      <p v-if="forkedNote" role="status" class="mt-2 text-sm text-emerald-700 dark:text-emerald-300">{{ forkedNote }}</p>
      <p v-if="forkFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
      <div v-if="data?.nextCursor" class="mt-2 flex justify-center">
        <AppButton variant="secondary" icon="chevronDown" @click="cursor = data.nextCursor ?? undefined">{{ t('states.next') }}</AppButton>
      </div>
    </StateBlock>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { api } from '../api/client'
import type { CatalogItem } from '../api/types'
import StateBlock from '../components/StateBlock.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppSelect from '../components/ui/AppSelect.vue'
import AppToolbar from '../components/ui/AppToolbar.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Plugins, plantillas y perfiles publicados. La firma del paquete sigue siendo la autoridad de instalación.',
  search: 'Buscar', kind: 'Tipo', allKinds: 'Todos', fork: 'Copiar a mi biblioteca', forked: 'Copiado a tu biblioteca como borrador privado.',
  publicOverlays: 'Overlays públicos', scripted: 'con script', forkOverlay: 'Copiar overlay',
} : {
  description: 'Published plugins, templates and profiles. Signed packages remain the installation authority.',
  search: 'Search', kind: 'Kind', allKinds: 'All kinds', fork: 'Copy to my library', forked: 'Copied to your library as a private draft.',
  publicOverlays: 'Public overlays', scripted: 'scripted', forkOverlay: 'Copy overlay',
})

const search = ref('')
const appliedQuery = ref('')
const kind = ref('')
const cursor = ref<string | undefined>(undefined)
const forking = ref<string | null>(null)
const forkedNote = ref('')
const forkFailed = ref(false)
const queryClient = useQueryClient()

const { data, isPending, error, refetch } = useQuery({
  queryKey: computed(() => ['catalog', appliedQuery.value, kind.value, cursor.value]),
  queryFn: () => api.catalogItems({ q: appliedQuery.value || undefined, kind: kind.value || undefined, cursor: cursor.value, limit: 50 }),
})
const items = computed(() => data.value?.items ?? [])
const publicOverlaysQuery = useQuery({
  queryKey: ['catalog', 'public-overlays'],
  queryFn: () => api.publicOverlays(),
})
const publicOverlays = computed(() => publicOverlaysQuery.data.value?.items ?? [])
const forkingOverlay = ref<string | null>(null)
async function forkOverlay(id: string) {
  forkingOverlay.value = id
  forkFailed.value = false
  forkedNote.value = ''
  try {
    await api.forkOverlay(id)
    forkedNote.value = copy.value.forked
    await queryClient.invalidateQueries({ queryKey: ['overlays'] })
  } catch {
    forkFailed.value = true
  } finally {
    forkingOverlay.value = null
  }
}

function applySearch() {
  appliedQuery.value = search.value.trim()
  cursor.value = undefined
}

async function fork(item: CatalogItem) {
  forking.value = item.identity.id
  forkFailed.value = false
  forkedNote.value = ''
  try {
    await api.forkDocument(item.identity.id)
    forkedNote.value = copy.value.forked
    await queryClient.invalidateQueries({ queryKey: ['library'] })
  } catch {
    forkFailed.value = true
  } finally {
    forking.value = null
  }
}
</script>
