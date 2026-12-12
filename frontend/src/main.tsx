import React from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter } from 'react-router-dom'

import App from './App'
import './styles.css'

// عميل TanStack Query — إعدادات مشتركة لكل التطبيق.
// staleTime قصير عن قصد: اللوحة لحظية، والبيانات القديمة مضلّلة في سياق أمني.
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 3_000,
      refetchOnWindowFocus: true,
      retry: 2,
    },
  },
})

const rootElement = document.getElementById('root')
if (!rootElement) {
  throw new Error('عنصر #root غير موجود في index.html')
}

ReactDOM.createRoot(rootElement).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </QueryClientProvider>
  </React.StrictMode>
)
