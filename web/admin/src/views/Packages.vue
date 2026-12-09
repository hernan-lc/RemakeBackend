<template>
  <div class="flex flex-col gap-4">
    <PageHeader :title="t('app.packages')" :description="copy.description" />
    <div class="grid items-start gap-5 xl:grid-cols-2">
      <AppCard label="package-create">
        <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.create }}</h2>
        <form class="mt-3 flex flex-col gap-3" @submit.prevent="create">
          <AppInput v-model="title" :label="copy.title" />
          <label class="flex flex-col gap-1 text-sm text-slate-700 dark:text-slate-300">
            {{ copy.items }}
            <textarea
              v-model="itemsText"
              rows="7"
              required
              class="scroll-thin rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              :placeholder="copy.itemsHint"
            />
          </label>
          <p v-if="createFailed" role="alert" class="text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
          <div><AppButton type="submit" size="sm" variant="primary" :loading="busy === 'create'">{{ copy.create }}</AppButton></div>
        </form>
      </AppCard>

      <AppCard label="package-open">
        <h2 class="text-sm font-semibold text-slate-900 dark:text-white">{{ copy.open }}</h2>
        <ul v-if="packageList.length" class="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
          <li v-for="pkg in packageList" :key="pkg.id" class="flex flex-wrap items-center gap-2 py-2 text-sm">
            <span class="min-w-0 flex-1 break-all font-medium text-slate-900 dark:text-white">{{ pkg.title }}</span>
            <span class="text-xs text-slate-500 dark:text-slate-400">{{ pkg.itemCount }} {{ copy.itemsCount }} · r{{ pkg.revision }}</span>
            <AppButton size="sm" variant="secondary" @click="selectPackage(pkg.id)">{{ copy.preflight }}</AppButton>
          </li>
        </ul>
        <form class="mt-3 flex flex-wrap items-end gap-2" @submit.prevent="loadPreflight">
          <AppInput v-model="packageId" :label="copy.packageId" />
          <AppButton type="submit" size="sm" variant="primary" :loading="busy === 'load'">{{ copy.preflight }}</AppButton>
          <AppButton size="sm" variant="ghost" icon="trash" :disabled="!packageId" :loading="busy === 'delete'" @click="remove">{{ copy.delete }}</AppButton>
        </form>
        <AppNotice v-if="preflight?.requiresScriptReview" tone="warn">{{ copy.scriptReview }}</AppNotice>
        <ul v-if="preflight" class="mt-3 divide-y divide-slate-100 dark:divide-slate-800">
          <li v-for="(item, index) in preflight.items" :key="index" class="flex flex-wrap items-center gap-2 py-2 text-sm">
            <span class="font-medium text-slate-900 dark:text-white">{{ item.kind }}</span>
            <span class="break-all font-mono text-xs text-slate-500 dark:text-slate-400">{{ item.id }}{{ item.version ? ` · ${item.version}` : '' }}{{ item.revision ? ` · r${item.revision}` : '' }}</span>
            <span class="flex-1" />
            <AppBadge v-if="item.hasScript" tone="warn">{{ copy.scripted }}</AppBadge>
            <AppBadge :tone="item.status === 'ready' ? 'success' : 'warn'">{{ item.status }}</AppBadge>
            <span class="text-xs text-slate-500 dark:text-slate-400">{{ item.permissions }}</span>
          </li>
        </ul>
        <p v-if="preflight" class="mt-2 text-xs text-slate-500 dark:text-slate-400">
          {{ preflight.canApply ? copy.canApply : copy.cannotApply }} · {{ copy.applyMode }}: {{ preflight.applyMode }}
        </p>
        <p v-if="loadFailed" role="alert" class="mt-3 text-sm text-red-700 dark:text-red-300">{{ t('errors.actionFailed') }}</p>
      </AppCard>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '../api/client'
import type { PackagePreflight, PackageSummary } from '../api/types'
import AppBadge from '../components/ui/AppBadge.vue'
import AppButton from '../components/ui/AppButton.vue'
import AppCard from '../components/ui/AppCard.vue'
import AppInput from '../components/ui/AppInput.vue'
import AppNotice from '../components/ui/AppNotice.vue'
import PageHeader from '../components/ui/PageHeader.vue'

const { t, locale } = useI18n()
const copy = computed(() => locale.value === 'es' ? {
  description: 'Paquetes de referencias fijadas (plugins, documentos, overlays). La nube nunca aplica un paquete: lo hace la aplicación.',
  create: 'Crear paquete', title: 'Título', items: 'Ítems (JSON)', itemsHint: '[{"kind":"overlay","id":"…","revision":1,"required":true}]',
  open: 'Abrir por ID', packageId: 'ID del paquete', preflight: 'Preflight', delete: 'Eliminar',
  scripted: 'con script', scriptReview: 'Este paquete fija un overlay con script: la aplicación debe revisar su código antes de restaurarlo.',
  canApply: 'Listo para aplicar desde la aplicación.', cannotApply: 'Hay ítems bloqueantes: revisa el estado de cada uno.',
  applyMode: 'Modo de aplicación', itemsCount: 'ítems',
} : {
  description: 'Pinned bundles of plugins, documents and overlays. The Cloud never applies a package; the app does.',
  create: 'Create package', title: 'Title', items: 'Items (JSON)', itemsHint: '[{"kind":"overlay","id":"…","revision":1,"required":true}]',
  open: 'Open by ID', packageId: 'Package ID', preflight: 'Preflight', delete: 'Delete',
  scripted: 'scripted', scriptReview: 'This package pins a scripted overlay: the app must review its code before restoring it.',
  canApply: 'Ready to apply from the app.', cannotApply: 'Blocking items remain: check each status.',
  applyMode: 'Apply mode', itemsCount: 'items',
})

const packageList = ref<PackageSummary[]>([])
const title = ref('')
const itemsText = ref('')
const packageId = ref('')
const preflight = ref<PackagePreflight | null>(null)
const busy = ref<string | null>(null)
const createFailed = ref(false)
const loadFailed = ref(false)

async function refreshList() {
  try {
    packageList.value = (await api.packagesList({ limit: 50 })).items
  } catch {
    // The by-ID form below still works without a list.
  }
}

function selectPackage(id: string) {
  packageId.value = id
  void loadPreflight()
}

async function create() {
  createFailed.value = false
  let items: unknown
  try {
    items = JSON.parse(itemsText.value) as unknown
    if (!Array.isArray(items)) throw new Error('items must be an array')
  } catch {
    createFailed.value = true
    return
  }
  busy.value = 'create'
  try {
    const created = await api.createPackage(title.value.trim(), items)
    packageId.value = created.id
    await loadPreflight()
    await refreshList()
  } catch {
    createFailed.value = true
  } finally {
    busy.value = null
  }
}

async function loadPreflight() {
  loadFailed.value = false
  busy.value = 'load'
  try {
    preflight.value = await api.packagePreflight(packageId.value.trim())
  } catch {
    preflight.value = null
    loadFailed.value = true
  } finally {
    busy.value = null
  }
}

onMounted(() => void refreshList())

async function remove() {
  busy.value = 'delete'
  loadFailed.value = false
  try {
    await api.deletePackage(packageId.value.trim())
    preflight.value = null
    await refreshList()
  } catch {
    loadFailed.value = true
  } finally {
    busy.value = null
  }
}
</script>
