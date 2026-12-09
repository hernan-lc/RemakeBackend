<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.overlays')" :description="copy.description" />
    <StateBlock :loading="isPending" :error="!!error" :retry="true" @retry="refetch">
      <div class="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <AppCard v-if="items.length" :padded="false" label="cloud-overlays">
          <ul class="divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="overlay in items" :key="overlay.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ overlay.name }}</p>
                <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{{ overlay.kind }} · r{{ overlay.revision }} · {{ overlay.status }}</p>
              </div>
              <AppBadge v-if="overlay.hasScript" tone="warn">{{ copy.scripted }}</AppBadge>
              <AppButton size="sm" variant="secondary" icon="eye" @click="open(overlay.id)">{{ copy.view }}</AppButton>
            </li>
          </ul>
        </AppCard>
        <EmptyState v-else :title="t('states.empty')" icon="layers" />

        <AppCard v-if="selectedId" label="overlay-detail">
          <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.revisions }}</h2>
          <StateBlock :loading="revisionsPending" :error="!!revisionsError" :retry="true" @retry="refetchRevisions">
            <ul v-if="revisions.length" class="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
              <li v-for="rev in revisions" :key="rev.revision" class="flex flex-wrap items-center gap-2 py-2 text-sm">
                <span class="font-mono">r{{ rev.revision }}</span>
                <AppBadge tone="neutral">{{ rev.status }}</AppBadge>
                <span v-if="rev.current" class="text-xs text-slate-500 dark:text-slate-400">{{ copy.current }}</span>
                <span class="flex-1" />
                <AppButton size="sm" variant="ghost" @click="openRevision(rev.revision)">{{ copy.view }}</AppButton>
              </li>
            </ul>
          </StateBlock>
          <AppNotice v-if="revisionDetail?.hasScript" tone="warn">{{ copy.scriptedWarning }}</AppNotice>
          <pre v-if="revisionDetail" class="scroll-thin mt-3 max-h-96 overflow-auto rounded-lg bg-slate-50 p-3 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">{{ pretty(revisionDetail.document) }}</pre>
          <p class="mt-3 text-xs text-slate-500 dark:text-slate-400">{{ copy.sourceNote }}</p>
          <div v-if="revisionDetail" class="mt-4 flex flex-wrap gap-2">
            <AppButton v-if="revisionDetail.status === 'draft' || revisionDetail.status === 'rejected'" size="sm" variant="secondary" :loading="busy" @click="submitForReview">{{ copy.submitReview }}</AppButton>
            <AppButton v-if="revisionDetail.status === 'pending' || revisionDetail.status === 'published'" size="sm" variant="secondary" :loading="busy" @click="withdrawRevision">{{ copy.withdraw }}</AppButton>
            <span v-if="revisionDetail.status === 'published'" class="self-center text-xs text-emerald-700 dark:text-emerald-300">{{ copy.publishedNote }}</span>
          </div>
          <div class="mt-4 flex flex-wrap gap-2">
            <AppButton size="sm" variant="secondary" :loading="busy" @click="pruneConfirming = !pruneConfirming">{{ copy.prune }}</AppButton>
            <AppButton size="sm" variant="ghost" icon="trash" :loading="busy" @click="confirming = !confirming">{{ copy.delete }}</AppButton>
          </div>
          <div v-if="pruneConfirming" class="mt-2 flex flex-wrap items-center gap-2" role="alert">
            <span class="text-sm text-slate-700 dark:text-slate-300">{{ copy.pruneConfirm }}</span>
            <AppButton size="sm" variant="primary" :loading="busy" @click="pruneRevisions">{{ t('states.confirm') }}</AppButton>
            <AppButton size="sm" variant="ghost" @click="pruneConfirming = false">{{ t('states.cancel') }}</AppButton>
          </div>
          <div v-if="confirming" class="mt-2 flex flex-wrap items-center gap-2" role="alert">
            <span class="text-sm text-slate-700 dark:text-slate-300">{{ copy.deleteConfirm }}</span>
            <AppButton size="sm" variant="primary" :loading="busy" @click="remove">{{ t('states.confirm') }}</AppButton>
            <AppButton size="sm" variant="ghost" @click="confirming = false">{{ t('states.cancel') }}</AppButton>
          </div>
          <p v-if="failed" role="alert" class="mt-3 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
        </AppCard>
      </div>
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
import type { OverlayRevision } from '../api/types'
import StateBlock from '../components/StateBlock.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppNotice from '../components/ui/AppNotice.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Copias privadas de tus widgets. «Con script» significa que la plantilla trae <script setup>: se muestra como texto y nunca se ejecuta aquí.',
  scripted: 'con script', view: 'Ver', revisions: 'Revisiones', current: 'actual',
  scriptedWarning: 'Este respaldo contiene un <script setup>. La nube lo validó sin ejecutarlo; revísalo antes de restaurarlo en la aplicación.',
  sourceNote: 'El código fuente se muestra como texto; este panel nunca lo ejecuta.',
  delete: 'Eliminar', deleteConfirm: '¿Eliminar este overlay y todas sus revisiones? Un paquete que lo fija bloqueará la eliminación.',
  submitReview: 'Enviar a revisión pública', withdraw: 'Retirar de revisión/publicación',
  prune: 'Podar revisiones viejas (conservar 10)', pruneConfirm: '¿Eliminar las revisiones borrador/rechazadas más allá de las 10 más nuevas? Nunca toca la actual, la pendiente ni la publicada.', pruneDone: 'Podado aplicado.',
  publishedNote: 'Publicado: visible para otros usuarios.', withdrawReason: 'Retirado por el propietario desde el panel.',
} : {
  description: 'Private backups of your widgets. “Scripted” means the template carries a <script setup>: it is shown as text and never executed here.',
  scripted: 'scripted', view: 'View', revisions: 'Revisions', current: 'current',
  scriptedWarning: 'This backup contains a <script setup>. The Cloud validated it without executing it; review it before restoring it in the app.',
  sourceNote: 'Source code is shown as text; this panel never executes it.',
  delete: 'Delete', deleteConfirm: 'Delete this overlay and all its revisions? A package pinning it will block deletion.',
  submitReview: 'Submit for public review', withdraw: 'Withdraw from review/publication',
  prune: 'Prune old revisions (keep 10)', pruneConfirm: 'Delete draft/rejected/withdrawn revisions beyond the newest 10? The current, pending, and published revisions are never touched.', pruneDone: 'Pruned.',
  publishedNote: 'Published: visible to other users.', withdrawReason: 'Withdrawn by the owner from the dashboard.',
})

const cursor = ref<string | undefined>(undefined)
const selectedId = ref<string | null>(null)
const revisionDetail = ref<OverlayRevision | null>(null)
const confirming = ref(false)
const pruneConfirming = ref(false)
const busy = ref(false)
const failed = ref(false)
const queryClient = useQueryClient()

const { data, isPending, error, refetch } = useQuery({
  queryKey: computed(() => ['overlays', cursor.value]),
  queryFn: () => api.overlays({ cursor: cursor.value, limit: 50 }),
})
const items = computed(() => data.value?.items ?? [])

const revisionsQuery = useQuery({
  queryKey: computed(() => ['overlays', selectedId.value, 'revisions']),
  queryFn: () => api.overlayRevisions(selectedId.value ?? ''),
  enabled: computed(() => selectedId.value !== null),
})
const revisions = computed(() => revisionsQuery.data.value?.items ?? [])
const revisionsPending = computed(() => revisionsQuery.isPending.value)
const revisionsError = computed(() => revisionsQuery.error.value)
const refetchRevisions = () => revisionsQuery.refetch()

function pretty(document: unknown): string {
  return JSON.stringify(document, null, 2)
}

function open(id: string) {
  selectedId.value = id
  revisionDetail.value = null
  confirming.value = false
  failed.value = false
}

async function openRevision(revision: number) {
  if (!selectedId.value) return
  revisionDetail.value = await api.overlayRevision(selectedId.value, revision).catch(() => null)
}

async function submitForReview() {
  if (!selectedId.value || !revisionDetail.value) return
  busy.value = true
  failed.value = false
  try {
    await api.submitOverlayReview(selectedId.value, revisionDetail.value.revision)
    await queryClient.invalidateQueries({ queryKey: ['overlays'] })
    await openRevision(revisionDetail.value.revision)
  } catch {
    failed.value = true
  } finally {
    busy.value = false
  }
}

async function withdrawRevision() {
  if (!selectedId.value || !revisionDetail.value) return
  busy.value = true
  failed.value = false
  try {
    await api.withdrawOverlay(selectedId.value, revisionDetail.value.revision, copy.value.withdrawReason)
    await queryClient.invalidateQueries({ queryKey: ['overlays'] })
    await openRevision(revisionDetail.value.revision)
  } catch {
    failed.value = true
  } finally {
    busy.value = false
  }
}

async function pruneRevisions() {
  if (!selectedId.value) return
  busy.value = true
  failed.value = false
  try {
    await api.pruneOverlay(selectedId.value, 10)
    pruneConfirming.value = false
    await queryClient.invalidateQueries({ queryKey: ['overlays'] })
    await refetchRevisions()
  } catch {
    failed.value = true
  } finally {
    busy.value = false
  }
}

async function remove() {
  if (!selectedId.value) return
  busy.value = true
  failed.value = false
  try {
    await api.deleteOverlay(selectedId.value)
    selectedId.value = null
    revisionDetail.value = null
    confirming.value = false
    await queryClient.invalidateQueries({ queryKey: ['overlays'] })
  } catch {
    failed.value = true
  } finally {
    busy.value = false
  }
}
</script>
