import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter';
import '@fontsource-variable/fraunces';
import './styles.css';
import { App } from './app';
import { Toasts } from './ui';

createRoot(document.getElementById('root')!).render(<StrictMode><Toasts><App /></Toasts></StrictMode>);
