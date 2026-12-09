<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.assets')" :description="copy.description" />
    <form class="flex flex-wrap items-end gap-2" @submit.prevent="upload">
      <AppInput v-model="label" :label="copy.label" />
      <input ref="fileInput" type="file" accept="image/png,image/jpeg,image/webp" class="text-sm text-slate-600 dark:text-slate-300" :aria-label="copy.file" />
      <AppButton type="submit" size="sm" variant="primary" icon="plus" :loading="busy === 'upload'">{{ copy.upload }}</AppButton>
    </form>
    <p v-if="uploadFailed" role="alert" class="text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
    <StateBlock :loading="isPending" :error="!!error" :retry="true" @retry="refetch">
      <AppCard v-if="items.length" :padded="false" label="cloud-assets">
        <ul class="divide-y divide-slate-100 dark:divide-slate-800">
          <li v-for="asset in items" :key="asset.id" class="flex flex-wrap items-center gap-3 px-4 py-3">
            <img :src="`/api/v3/assets/${asset.id}`" :alt="asset.label || asset.mime" class="size-12 rounded-lg border border-slate-200 object-cover dark:border-slate-700" loading="lazy" />
            <div class="min-w-0 flex-1">
              <p class="break-all text-sm font-semibold text-slate-900 dark:text-white">{{ asset.label || asset.mime }}</p>
              <p class="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{{ asset.width }}×{{ asset.height }} · {{ asset.size }} B · {{ formatDateTime(asset.createdAt, locale) }}</p>
              <p class="break-all font-mono text-[11px] text-slate-400">{{ asset.sha256 }}</p>
            </div>
            <template v-if="renaming === asset.id">
              <AppInput v-model="renameText" :label="copy.label" />
              <AppButton size="sm" variant="primary" :loading="busy === asset.id" @click="saveLabel(asset)">{{ t('states.confirm') }}</AppButton>
              <AppButton size="sm" variant="ghost" @click="renaming = null">{{ t('states.cancel') }}</AppButton>
            </template>
            <template v-else>
              <AppButton size="sm" variant="secondary" @click="startRename(asset)">{{ copy.rename }}</AppButton>
              <AppButton size="sm" variant="ghost" icon="trash" :loading="busy === asset.id" @click="remove(asset.id)">{{ t('states.confirm') }}</AppButton>
            </template>
          </li>
        </ul>
      </AppCard>
      <EmptyState v-else :title="t('states.empty')" icon="image" />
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
import type { CloudAsset } from '../api/types'
import { formatDateTime } from '../utils/format'
import StateBlock from '../components/StateBlock.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppInput from '../components/ui/AppInput.vue'
import EmptyState from '../components/ui/EmptyState.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Imágenes PNG, JPEG o WebP de hasta 512 KiB para tus widgets. Cambiar el nombre no altera los bytes.',
  label: 'Etiqueta', file: 'Archivo de imagen', upload: 'Subir', rename: 'Renombrar',
} : {
  description: 'PNG, JPEG or WebP images up to 512 KiB for your widgets. Renaming never changes the bytes.',
  label: 'Label', file: 'Image file', upload: 'Upload', rename: 'Rename',
})

const MAX_BYTES = 512 * 1024
const cursor = ref<string | undefined>(undefined)
const label = ref('')
const fileInput = ref<HTMLInputElement | null>(null)
const busy = ref<string | null>(null)
const renaming = ref<string | null>(null)
const renameText = ref('')
const uploadFailed = ref(false)
const queryClient = useQueryClient()

const { data, isPending, error, refetch } = useQuery({
  queryKey: computed(() => ['assets', cursor.value]),
  queryFn: () => api.assets({ cursor: cursor.value, limit: 50 }),
})
const items = computed(() => data.value?.items ?? [])

async function upload() {
  const file = fileInput.value?.files?.[0]
  uploadFailed.value = false
  if (!file || file.size === 0 || file.size > MAX_BYTES) {
    uploadFailed.value = true
    return
  }
  busy.value = 'upload'
  try {
    const asset = await api.uploadAsset(new Uint8Array(await file.arrayBuffer()), file.type || 'application/octet-stream')
    if (label.value.trim()) await api.setAssetLabel(asset.id, label.value.trim())
    if (fileInput.value) fileInput.value.value = ''
    label.value = ''
    await queryClient.invalidateQueries({ queryKey: ['assets'] })
  } catch {
    uploadFailed.value = true
  } finally {
    busy.value = null
  }
}

function startRename(asset: CloudAsset) {
  renaming.value = asset.id
  renameText.value = asset.label ?? ''
}

async function saveLabel(asset: CloudAsset) {
  busy.value = asset.id
  try {
    await api.setAssetLabel(asset.id, renameText.value.trim() || null)
    renaming.value = null
    await queryClient.invalidateQueries({ queryKey: ['assets'] })
  } catch {
    uploadFailed.value = true
  } finally {
    busy.value = null
  }
}

async function remove(id: string) {
  busy.value = id
  try {
    await api.deleteAsset(id)
    await queryClient.invalidateQueries({ queryKey: ['assets'] })
  } catch {
    uploadFailed.value = true
  } finally {
    busy.value = null
  }
}
</script>
