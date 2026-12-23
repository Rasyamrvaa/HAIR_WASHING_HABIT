self.addEventListener('push',e=>{const d=e.data.json();self.navigator.setAppBadge?.(1);e.waitUntil(self.registration.showNotification(d.title,{body:d.body}))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(clients.openWindow('/?display=1'))});
