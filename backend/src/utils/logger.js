const formatLog = (level, message) => {
  const ts = new Date().toISOString();
  return `[${ts}] [${level}] ${message}`;
};

export const logger = {
  info: (msg) => console.log(formatLog('INFO', msg)),
  warn: (msg) => console.warn(formatLog('WARN', msg)),
  error: (msg, err) => {
    console.error(formatLog('ERROR', msg));
    if (err) console.error(err);
  },
};
