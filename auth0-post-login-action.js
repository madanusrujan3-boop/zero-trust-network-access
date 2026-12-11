exports.onExecutePostLogin = async (event, api) => {
  const namespace = 'https://ztna-demo.example.com';

  if (event.authorization) {
    api.idToken.setCustomClaim(`${namespace}/roles`, event.authorization.roles || []);
    api.accessToken.setCustomClaim(`${namespace}/roles`, event.authorization.roles || []);

    api.idToken.setCustomClaim(`${namespace}/permissions`, event.authorization.permissions || []);
    api.accessToken.setCustomClaim(`${namespace}/permissions`, event.authorization.permissions || []);
  }
};
