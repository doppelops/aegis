import React, { useMemo, useState } from 'react';
import ReactDOM from 'react-dom/client';
import { MantineProvider } from '@mantine/core';
import { Notifications } from '@mantine/notifications';
import '@mantine/core/styles.css';
import '@mantine/notifications/styles.css';
import './styles/console.css';
import { App } from './App';
import {
  ThemeId,
  buildCssVariablesResolver,
  buildMantineTheme,
  getThemePreset,
  loadSavedTheme,
  saveTheme,
} from './themes';

function Root() {
  const [themeId, setThemeId] = useState<ThemeId>(() => loadSavedTheme());
  const preset = useMemo(() => getThemePreset(themeId), [themeId]);
  const theme = useMemo(() => buildMantineTheme(preset), [preset]);
  const cssVariablesResolver = useMemo(() => buildCssVariablesResolver(preset), [preset]);

  const handleThemeChange = (next: ThemeId) => {
    setThemeId(next);
    saveTheme(next);
  };

  return (
    <MantineProvider
      theme={theme}
      cssVariablesResolver={cssVariablesResolver}
      defaultColorScheme="dark"
    >
      <Notifications position="top-right" />
      <App themeId={themeId} onThemeChange={handleThemeChange} />
    </MantineProvider>
  );
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
