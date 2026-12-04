# ``Store``

An in-memory transactional state store with typed tables, secondary indexes, owned snapshots and change notifications.

## Topics

### Essentials

- <doc:StoreSchemas>
- <doc:StoreTransactions>
- <doc:StoreNotifications>

### Reference coverage

- <doc:StoreReferenceCoverage>

### Database

- ``KVStore``
- ``StoreDatabase``
- ``StoreSnapshot``
- ``StoreTransaction``
- ``StoreRollbackPolicy``
- ``StoreError``

### Schema declarations

- ``StoreSchema``
- ``TableDescriptor``
- ``SingletonDescriptor``
- ``DefaultSingletonDescriptor``
- ``IndexDescriptor``
- ``SingleKeyIndexDescriptor``
- ``TableStorage``
- ``NoIndexes``
- ``IndexStorage``
- ``IndexPair``
- ``StoreMap``

### Notifications

- ``Subscriber``
- ``Subscription``
- ``StoreNotification``
- ``SingletonEvent``
- ``TableEvent``
