// frontend/src/App.js
// © 2026 CYBERDUDEBIVASH Ecosystem (Bivash Kumar) – All Rights Reserved

import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider, createTheme } from '@mui/material/styles';
import CssBaseline from '@mui/material/CssBaseline';
import Dashboard from './Dashboard';
import Login from './Login';

const theme = createTheme({
  palette: {
    mode: 'dark',
    primary: { main: '#d32f2f' },
    secondary: { main: '#1976d2' },
    background: { default: '#0a0a0a', paper: '#121212' },
  },
  typography: {
    fontFamily: '"Inter", "Roboto Mono", monospace',
  },
});

function App() {
  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Router>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/" element={<Dashboard />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Router>
    </ThemeProvider>
  );
}

export default App;
