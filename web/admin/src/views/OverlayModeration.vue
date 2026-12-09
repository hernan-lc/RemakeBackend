<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="copy.title" :description="copy.description" />
    <RouterLink to="/app/moderation" class="self-start rounded-lg px-3 py-2 text-sm font-medium text-indigo-700 underline dark:text-indigo-300">{{ copy.back }}</RouterLink>
    <StateBlock :loading="isPending" :error="!!error && !forbidden" :retry="true" @retry="refetch">
      <div class="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
        <AppNotice v-if="forbidden" tone="warn">{{ copy.forbidden }}</AppNotice>
        <AppCard v-else-if="items.length" :padded="false" label="overlay-review-queue">
          <ul class="divide-y divide-slate-100 dark:divide-slate-800">
            <li v-for="item in items" :key="`${item.id}/${item.revision}`" class="flex flex-wrap items-center gap-3 px-4 py-3">
              <div class="min-w-0 flex-1">
                <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ item.title }}</p>
                <p class="mt-0.5 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">{{ item.owner }} · r{{ item.revision }} · {{ formatDateTime(item.createdAt, locale) }}</p>
              </div>
              <AppBadge v-if="item.hasScript" tone="warn">{{ copy.scripted }}</AppBadge>
              <AppButton size="sm" variant="secondary" icon="eye" @click="selected = item">{{ copy.review }}</AppButton>
            </li>
          </ul>
        </AppCard>
        <EmptyState v-else :title="copy.empty" icon="layers" />

        <AppCard v-if="selected" label="overlay-review-detail">
          <h2 class="break-all text-base font-semibold text-slate-900 dark:text-white">{{ selected.title }}</h2>
          <p class="mt-1 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">SHA-256 {{ selected.sha256 }}</p>
          <AppNotice v-if="selected.hasScript" tone="warn">{{ copy.scriptedWarning }}</AppNotice>
          <p class="mt-2 text-sm text-slate-600 dark:text-slate-300">{{ copy.reviewHint }}</p>
          <pre class="scroll-thin mt-3 max-h-96 overflow-auto rounded-lg bg-slate-50 p-3 text-xs text-slate-800 dark:bg-slate-800 dark:text-slate-200">{{ pretty(selected.document) }}</pre>
          <AppInput v-model="reason" :label="copy.reason" class="mt-4" />
          <div class="mt-3 flex flex-wrap gap-2">
            <AppButton size="sm" variant="primary" :loading="busy === 'approve'" :disabled="!reason.trim()" @click="confirming = confirming === 'approve' ? null : 'approve'">{{ copy.approve }}</AppButton>
            <AppButton size="sm" variant="secondary" :loading="busy === 'reject'" :disabled="!reason.trim()" @click="confirming = confirming === 'reject' ? null : 'reject'">{{ copy.reject }}</AppButton>
            <AppButton size="sm" variant="ghost" :loading="busy === 'withdraw'" :disabled="!reason.trim()" @click="confirming = confirming === 'withdraw' ? null : 'withdraw'">{{ copy.withdraw }}</AppButton>
          </div>
          <div v-if="confirming" class="mt-3 flex flex-wrap items-center gap-2" role="alert">
            <span class="text-sm text-slate-700 dark:text-slate-300">{{ copy.confirm }}: {{ confirming }}</span>
            <AppButton size="sm" variant="primary" :loading="busy !== null" @click="decide">{{ t('states.confirm') }}</AppButton>
            <AppButton size="sm" variant="ghost" @click="confirming = null">{{ t('states.cancel') }}</AppButton>
          </div>
          <p v-if="failed" role="alert" class="mt-3 text-sm text-red-700 dark:text-red-300">{{ copy.failed }}</p>
          <p v-if="saved" role="status" class="mt-3 text-sm text-emerald-700 dark:text-emerald-300">{{ copy.saved }}</p>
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
import { RouterLink } from 'vue-router'
import { ApiError, api } from '../api/client'
import type { OverlayReviewItem } from '../api/types'
import { formatDateTime } from '../utils/format'
import StateBlock from '../components/StateBlock.vue'
import AppBadge from '../components/ui/AppBadge.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppInput from '../components/ui/AppInput.vue'
import AppNotice from '../components/ui/AppNotice.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  title: 'Moderación de overlays', back: 'Volver a moderación de releases',
  description: 'Revisa overlays enviados para publicación. La aprobación solo hace pública la revisión; el código nunca se ejecuta aquí.',
  review: 'Revisar', empty: 'No hay overlays pendientes en esta página.', scripted: 'con script',
  scriptedWarning: 'Este overlay contiene un <script setup>. Se validó al compilar (imports permitidos: vue, animejs); revísalo como texto antes de aprobar.',
  reviewHint: 'Revisa el comportamiento y la plantilla completos. Aprobar publica esta revisión exacta; retirarla la despublica.',
  reason: 'Motivo obligatorio', approve: 'Aprobar y publicar', reject: 'Rechazar', withdraw: 'Retirar',
  confirm: 'Confirmar', saved: 'Decisión guardada.', failed: 'No se pudo confirmar el resultado. Actualiza y revisa el estado antes de reintentar.',
  forbidden: 'Tu sesión no tiene permiso para moderar overlays.',
} : {
  title: 'Overlay moderation', back: 'Back to release moderation',
  description: 'Review overlays submitted for publication. Approval only publishes the revision; code is never executed here.',
  review: 'Review', empty: 'No pending overlays on this page.', scripted: 'scripted',
  scriptedWarning: 'This overlay contains a <script setup>. It was compile-validated (allowed imports: vue, animejs); review it as text before approving.',
  reviewHint: 'Review the full behavior and template. Approving publishes this exact revision; withdrawing unpublishes it.',
  reason: 'Reason (required)', approve: 'Approve & publish', reject: 'Reject', withdraw: 'Withdraw',
  confirm: 'Confirm', saved: 'Decision saved.', failed: 'Could not confirm the outcome. Refresh and check state before retrying.',
  forbidden: 'Your session may not moderate overlays.',
})

const cursor = ref<string | undefined>(undefined)
const selected = ref<OverlayReviewItem | null>(null)
const reason = ref('')
const confirming = ref<'approve' | 'reject' | 'withdraw' | null>(null)
const busy = ref<string | null>(null)
const failed = ref(false)
const saved = ref(false)
const queryClient = useQueryClient()

const { data, isPending, error, refetch } = useQuery({
  queryKey: computed(() => ['moderation', 'overlays', cursor.value]),
  queryFn: () => api.overlayReviewQueue(cursor.value),
})
const items = computed(() => data.value?.items ?? [])
const forbidden = computed(() => error.value instanceof ApiError && (error.value.status === 401 || error.value.status === 403))

function pretty(document: unknown): string {
  return JSON.stringify(document, null, 2)
}

async function decide() {
  const item = selected.value
  const action = confirming.value
  if (!item || !action || !reason.value.trim()) return
  busy.value = action
  failed.value = false
  saved.value = false
  try {
    if (action === 'withdraw') {
      await api.moderateWithdrawOverlay(item.id, item.revision, reason.value.trim())
    } else {
      await api.decideOverlay(item.id, item.revision, action, reason.value.trim())
    }
    saved.value = true
    confirming.value = null
    reason.value = ''
    selected.value = null
    await queryClient.invalidateQueries({ queryKey: ['moderation', 'overlays'] })
  } catch {
    failed.value = true
  } finally {
    busy.value = null
  }
}
</script>
