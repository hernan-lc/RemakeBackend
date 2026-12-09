<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.library')" :description="copy.description" />
    <AppToolbar v-model="search" :search-label="copy.searchPage" :refresh-label="t('states.refresh')" @refresh="refetch">
      <template #filters>
        <AppSelect v-model="kindFilter" :label="copy.kind" class="[&>span:first-child]:sr-only">
          <option value="">{{ copy.allKinds }}</option>
          <option value="template">template</option>
          <option value="profile">profile</option>
        </AppSelect>
      </template>
    </AppToolbar>
    <AppCard label="library-create">
      <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.create }}</h2>
      <form class="mt-3 flex flex-col gap-3" @submit.prevent="createDocument">
        <div class="flex flex-wrap items-end gap-2">
          <AppSelect v-model="createKind" :label="copy.kind" class="[&>span:first-child]:sr-only">
            <option value="template">template</option>
            <option value="profile">profile</option>
          </AppSelect>
          <AppButton type="submit" size="sm" variant="primary" icon="plus" :loading="creating">{{ copy.create }}</AppButton>
        </div>
        <textarea
          v-model="createText"
          rows="6"
          class="scroll-thin rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          :placeholder="copy.createHint"
        />
      </form>
      <p v-if="createFailed" role="alert" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
    </AppCard>
    <StateBlock :loading="isPending" :error="!!error" :retry="true" @retry="refetch">
      <div class="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <AppCard v-if="filtered.length" :padded="false" label="library-documents">
          <ul class="divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="doc in filtered" :key="doc.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ doc.title }}</p>
                <p class="mt-0.5 break-all font-mono text-xs text-slate-500 dark:text-slate-400">{{ doc.kind }} · {{ doc.slug }} · r{{ doc.revision }}</p>
              </div>
              <AppBadge :tone="doc.status === 'published' ? 'success' : doc.status === 'pending' ? 'warn' : 'neutral'">{{ doc.status }}</AppBadge>
              <AppButton size="sm" variant="secondary" icon="eye" @click="open(doc)">{{ copy.view }}</AppButton>
            </li>
          </ul>
        </AppCard>
        <EmptyState v-else :title="t('states.empty')" icon="folder" />

        <AppCard v-if="selected" label="library-detail">
          <h2 class="break-all text-base font-semibold text-slate-900 dark:text-white">{{ selected.title }}</h2>
          <p class="mt-1 break-all font-mono text-xs text-slate-500 dark:text-slate-400">{{ selected.kind }} · {{ selected.slug }} · revision {{ selected.revision }} · {{ selected.status }}</p>
          <p class="mt-1 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">SHA-256 {{ selected.sha256 }}</p>
          <p v-if="selected.forkOf" class="mt-1 text-xs text-slate-600 dark:text-slate-300">{{ copy.forkedFrom }} <span class="break-all font-mono">{{ selected.forkOf.documentId }}</span> r{{ selected.forkOf.revision }}</p>

          <div class="mt-4 flex flex-wrap gap-2">
            <AppButton size="sm" variant="secondary" :loading="busy === 'submit'" :disabled="selected.status !== 'draft'" @click="act('submit')">{{ copy.submit }}</AppButton>
            <AppButton size="sm" variant="secondary" :loading="busy === 'withdraw'" @click="act('withdraw')">{{ copy.withdraw }}</AppButton>
            <AppButton size="sm" variant="ghost" icon="trash" :loading="busy === 'delete'" @click="confirmingDelete = !confirmingDelete">{{ t('states.confirm') }}</AppButton>
          </div>
          <div v-if="confirmingDelete" class="mt-3 flex flex-wrap items-center gap-2" role="alert">
            <span class="text-sm text-red-700 dark:text-red-300">{{ copy.deleteConfirm }}</span>
            <AppButton size="sm" variant="primary" :loading="busy === 'delete'" @click="act('delete')">{{ t('states.confirm') }}</AppButton>
            <AppButton size="sm" variant="ghost" @click="confirmingDelete = false">{{ t('states.cancel') }}</AppButton>
          </div>
          <p v-if="actionFailed" role="alert" class="mt-3 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>

          <div class="mt-4 flex flex-col gap-2">
            <label class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.edit }}</label>
            <textarea
              v-model="editText"
              rows="8"
              class="scroll-thin rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
            <div><AppButton size="sm" variant="primary" :loading="busy === 'save'" @click="saveEdit">{{ copy.saveRevision }}</AppButton></div>
            <p v-if="editFailed" role="alert" class="text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
          </div>

          <h3 class="mt-5 text-sm font-semibold text-slate-900 dark:text-white">{{ copy.revisions }}</h3>
          <ul v-if="versions.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="v in versions" :key="v.revision" class="flex items-center gap-2 py-2 text-sm">
              <span class="font-mono">r{{ v.revision }}</span>
              <AppBadge tone="neutral">{{ v.status }}</AppBadge>
              <span class="flex-1" />
              <AppButton size="sm" variant="ghost" @click="openVersion(v.revision)">{{ copy.view }}</AppButton>
            </li>
          </ul>
          <pre v-if="detail" class="scroll-thin mt-4 max-h-96 overflow-auto rounded-lg bg-slate-50 p-3 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">{{ pretty(detail) }}</pre>
          <p class="mt-3 text-xs text-slate-500 dark:text-slate-400">{{ copy.sourceNote }}</p>
        </AppCard>
      </div>
    </StateBlock>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { api } from '../api/client'
import type { LibraryDocument, LibraryDocumentSummary } from '../api/types'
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
  description: 'Tus plantillas y perfiles privados. La edición se hace en la aplicación; aquí inspeccionas, envías a revisión o retiras.',
  searchPage: 'Buscar en esta página', kind: 'Tipo', allKinds: 'Todos', view: 'Ver', submit: 'Enviar a revisión',
  withdraw: 'Retirar', revisions: 'Revisiones', deleteConfirm: '¿Eliminar este documento y todas sus revisiones?',
  forkedFrom: 'Copiado de', sourceNote: 'El contenido se muestra como texto; nunca se ejecuta en este panel.',
  create: 'Crear documento', createHint: 'Documento JSON (.tiktemplate/.tikprofile)…', edit: 'Editar (JSON)', saveRevision: 'Guardar nueva revisión',
} : {
  description: 'Your private templates and profiles. Editing happens in the app; here you inspect, submit for review, or withdraw.',
  searchPage: 'Search this page', kind: 'Kind', allKinds: 'All kinds', view: 'View', submit: 'Submit for review',
  withdraw: 'Withdraw', revisions: 'Revisions', deleteConfirm: 'Delete this document and all its revisions?',
  forkedFrom: 'Forked from', sourceNote: 'Content is shown as text; it is never executed in this panel.',
  create: 'Create document', createHint: 'JSON document (.tiktemplate/.tikprofile)…', edit: 'Edit (JSON)', saveRevision: 'Save new revision',
})

const createKind = ref<'template' | 'profile'>('template')
const createText = ref('')
const creating = ref(false)
const createFailed = ref(false)
const editText = ref('')
const editFailed = ref(false)
const search = ref('')
const kindFilter = ref('')
const selectedId = ref<string | null>(null)
const detail = ref<LibraryDocument | null>(null)
const busy = ref<string | null>(null)
const confirmingDelete = ref(false)
const actionFailed = ref(false)
const queryClient = useQueryClient()

const { data, isPending, error, refetch } = useQuery({
  queryKey: computed(() => ['library', kindFilter.value]),
  queryFn: () => api.libraryDocuments({ kind: kindFilter.value || undefined }),
})
const documents = computed(() => data.value?.items ?? [])
const filtered = computed(() => {
  const q = search.value.trim().toLowerCase()
  return q ? documents.value.filter((d) => [d.title, d.slug, d.kind, d.status].some((p) => p.toLowerCase().includes(q))) : documents.value
})
const selected = computed(() => documents.value.find((d) => d.id === selectedId.value) ?? null)

const versionsQuery = useQuery({
  queryKey: computed(() => ['library', selectedId.value, 'versions']),
  queryFn: () => api.libraryVersions(selectedId.value ?? ''),
  enabled: computed(() => selectedId.value !== null),
})
const versions = computed(() => versionsQuery.data.value?.items ?? [])

function pretty(doc: LibraryDocument): string {
  return JSON.stringify(doc.document, null, 2)
}

async function open(doc: LibraryDocumentSummary) {
  selectedId.value = doc.id
  confirmingDelete.value = false
  actionFailed.value = false
  detail.value = await api.libraryDocument(doc.id).catch(() => null)
  editText.value = detail.value ? JSON.stringify(detail.value.document, null, 2) : ''
}

async function openVersion(revision: number) {
  if (!selectedId.value) return
  detail.value = await api.libraryVersion(selectedId.value, revision).catch(() => null)
  editText.value = detail.value ? JSON.stringify(detail.value.document, null, 2) : ''
}

async function createDocument() {
  creating.value = true
  createFailed.value = false
  try {
    const parsed: unknown = JSON.parse(createText.value)
    const created = await api.createLibraryDocument(createKind.value, parsed)
    createText.value = ''
    await queryClient.invalidateQueries({ queryKey: ['library'] })
    await open(created)
  } catch {
    createFailed.value = true
  } finally {
    creating.value = false
  }
}

async function saveEdit() {
  const doc = selected.value
  if (!doc) return
  busy.value = 'save'
  editFailed.value = false
  try {
    const parsed: unknown = JSON.parse(editText.value)
    await api.updateLibraryDocument(doc.id, doc.revision, parsed)
    await queryClient.invalidateQueries({ queryKey: ['library'] })
    await open(doc)
  } catch {
    editFailed.value = true
  } finally {
    busy.value = null
  }
}

async function act(action: 'submit' | 'withdraw' | 'delete') {
  const doc = selected.value
  if (!doc) return
  busy.value = action
  actionFailed.value = false
  try {
    if (action === 'submit') await api.submitLibraryVersion(doc.id, doc.revision)
    else if (action === 'withdraw') await api.withdrawLibraryVersion(doc.id, doc.revision, copy.value.withdraw)
    else {
      await api.deleteLibraryDocument(doc.id, doc.revision)
      selectedId.value = null
      detail.value = null
      confirmingDelete.value = false
    }
    await queryClient.invalidateQueries({ queryKey: ['library'] })
  } catch {
    actionFailed.value = true
  } finally {
    busy.value = null
  }
}
</script>
