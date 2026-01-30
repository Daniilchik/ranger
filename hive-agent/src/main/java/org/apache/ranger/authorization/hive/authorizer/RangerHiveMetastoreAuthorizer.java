/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.ranger.authorization.hive.authorizer;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.hive.metastore.MetaStoreFilterHook;
import org.apache.hadoop.hive.metastore.MetaStorePreEventListener;
import org.apache.hadoop.hive.metastore.api.*;
import org.apache.hadoop.hive.metastore.events.*;
import org.apache.hadoop.hive.ql.security.authorization.plugin.*;
import org.apache.hadoop.security.UserGroupInformation;
import org.apache.ranger.plugin.policyengine.RangerAccessResult;
import org.apache.ranger.plugin.util.RangerAccessRequestUtil;
import org.apache.ranger.plugin.util.RangerRequestedResources;

import java.io.IOException;
import java.util.*;

public class RangerHiveMetastoreAuthorizer extends MetaStorePreEventListener implements MetaStoreFilterHook {
    private static final Log LOG = LogFactory.getLog(RangerHiveMetastoreAuthorizer.class);

    private static volatile RangerHivePlugin hivePlugin;

    private String appType = "hiveMetastore";

    public RangerHiveMetastoreAuthorizer(Configuration config) {
        super(config);
        LOG.info("RangerHiveMetastoreAuthorizer() initialized");
    }

    @Override
    public void onEvent(PreEventContext context)
            throws MetaException, NoSuchObjectException, InvalidOperationException {

        LOG.debug("==> RangerHiveMetastoreAuthorizer.onEvent(): " + context.getEventType());

        RangerHivePlugin plugin = hivePlugin;

        if (plugin == null) {
            synchronized (RangerHiveMetastoreAuthorizer.class) {
                plugin = hivePlugin;
                if (plugin == null) {
                    plugin = new RangerHivePlugin(appType);
                    plugin.init();
                    hivePlugin = plugin;
                    LOG.info("Initialized RangerHivePlugin for appType=" + appType);
                }
            }
        }

        RangerHiveAuditHandler auditHandler = new RangerHiveAuditHandler();
        RangerAccessResult result = null;
        RangerHiveResource resource = null;
        RangerHiveAccessRequest request = null;
        String user;

        try {
            UserGroupInformation ugi = getCurrentUser();
            user = ugi.getUserName();
            LOG.debug("Current UGI user: " + user);

            HiveAuthzContext authzContext = new HiveAuthzContext.Builder().build();

            HiveAuthzSessionContext.Builder authzContextBuilder = new HiveAuthzSessionContext.Builder();
            authzContextBuilder.setClientType(HiveAuthzSessionContext.CLIENT_TYPE.HIVEMETASTORE);
            authzContextBuilder.setSessionString("HiveMetastore");
            HiveAuthzSessionContext authzSessionContext = authzContextBuilder.build();

            RangerRequestedResources requestedResources = new RangerRequestedResources();

            HiveOperationType hiveOpType = null;
            HiveAccessType accessType = null;
            Table table;
            Database db;

            switch (context.getEventType()) {
                case CREATE_DATABASE:
                    hiveOpType = HiveOperationType.CREATEDATABASE;
                    accessType = HiveAccessType.CREATE;
                    db = ((PreCreateDatabaseEvent) context).getDatabase();
                    resource = new RangerHiveResource(
                            HiveObjectType.DATABASE,
                            db.getName());
                    break;

                case DROP_DATABASE:
                    hiveOpType = HiveOperationType.DROPDATABASE;
                    accessType = HiveAccessType.DROP;
                    db = ((PreDropDatabaseEvent) context).getDatabase();
                    resource = new RangerHiveResource(
                            HiveObjectType.DATABASE,
                            db.getName());
                    break;

                case READ_DATABASE:
                    hiveOpType = HiveOperationType.QUERY;
                    accessType = HiveAccessType.SELECT;
                    db = ((PreReadDatabaseEvent) context).getDatabase();
                    resource = new RangerHiveResource(
                            HiveObjectType.DATABASE,
                            db.getName());
                    break;

                case CREATE_TABLE:
                    hiveOpType = HiveOperationType.CREATETABLE;
                    accessType = HiveAccessType.CREATE;
                    table = ((PreCreateTableEvent) context).getTable();
                    resource = new RangerHiveResource(
                            HiveObjectType.TABLE,
                            table.getDbName(),
                            table.getTableName());
                    break;

                case DROP_TABLE:
                    hiveOpType = HiveOperationType.DROPTABLE;
                    accessType = HiveAccessType.DROP;
                    table = ((PreDropTableEvent) context).getTable();
                    resource = new RangerHiveResource(
                            HiveObjectType.TABLE,
                            table.getDbName(),
                            table.getTableName());
                    break;

                case ALTER_TABLE:
                    hiveOpType = HiveOperationType.ALTERTABLE_PROPERTIES;
                    accessType = HiveAccessType.ALTER;
                    table = ((PreAlterTableEvent) context).getOldTable();
                    resource = new RangerHiveResource(
                            HiveObjectType.TABLE,
                            table.getDbName(),
                            table.getTableName());
                    break;

                case READ_TABLE:
                    hiveOpType = HiveOperationType.QUERY;
                    accessType = HiveAccessType.SELECT;
                    table = ((PreReadTableEvent) context).getTable();
                    resource = new RangerHiveResource(
                            HiveObjectType.TABLE,
                            table.getDbName(),
                            table.getTableName());
                    break;

                case ADD_PARTITION:
                    hiveOpType = HiveOperationType.ALTERTABLE_ADDPARTS;
                    accessType = HiveAccessType.ALTER;
                    table = ((PreAddPartitionEvent) context).getTable();
                    resource = new RangerHiveResource(
                            HiveObjectType.PARTITION,
                            table.getDbName(),
                            table.getTableName());
                    break;

                case DROP_PARTITION:
                    hiveOpType = HiveOperationType.ALTERTABLE_DROPPARTS;
                    accessType = HiveAccessType.ALTER;
                    table = ((PreDropPartitionEvent) context).getTable();
                    resource = new RangerHiveResource(
                            HiveObjectType.PARTITION,
                            table.getDbName(),
                            table.getTableName());
                    break;

                case ALTER_PARTITION:
                    hiveOpType = HiveOperationType.ALTERTABLE_PROPERTIES;
                    accessType = HiveAccessType.ALTER;
                    String dbName = ((PreAlterPartitionEvent) context).getDbName();
                    String tblName = ((PreAlterPartitionEvent) context).getTableName();
                    resource = new RangerHiveResource(
                            HiveObjectType.PARTITION,
                            dbName,
                            tblName);
                    break;

                case LOAD_PARTITION_DONE:
                case AUTHORIZATION_API_CALL:
                    LOG.debug("Skipping eventType=" + context.getEventType());
                    break;

                default:
                    LOG.debug("RangerHiveMetastoreAuthorizer: unsupported eventType=" + context.getEventType());
                    break;
            }

            if (resource != null && hiveOpType != null && accessType != null) {
                LOG.debug("Determined Ranger resource: " + resource);
                resource.setServiceDef(hivePlugin.getServiceDef());

                request = new RangerHiveAccessRequest(
                        resource,
                        user,
                        null,
                        null,
                        hiveOpType,
                        accessType,
                        authzContext,
                        authzSessionContext);

                LOG.debug("RangerHiveAccessRequest: " + request);

                RangerAccessRequestUtil.setRequestedResourcesInContext(
                        request.getContext(), requestedResources);

                result = hivePlugin.isAccessAllowed(request, auditHandler);

                LOG.debug("RangerHiveAccessResult: " + result);
            }

        } catch (Exception e) {
            LOG.error("Error in RangerHiveMetastoreAuthorizer.onEvent()", e);
            throw new InvalidOperationException("MetastorePreEventListener.onEvent exception: " + e.getMessage());
        } finally {
            try {
                auditHandler.flushAudit();
            } catch (Throwable t) {
                LOG.error("Error flushing Ranger audit", t);
            }
        }

        if (result != null && !result.getIsAllowed()) {
            String path = (request != null && request.getResource() != null)
                    ? request.getResource().getAsString()
                    : "<unknown>";
            LOG.debug("Access denied, request=" + request);
            throw new InvalidOperationException(String.format(
                    "Permission denied: user [%s] does not have [%s] privilege on [%s]",
                    user,
                    (request != null && request.getHiveAccessType() != null)
                            ? request.getHiveAccessType().name()
                            : "<unknown>",
                    path));
        }

        LOG.debug("<== RangerHiveMetastoreAuthorizer.onEvent(): " + context.getEventType());
    }

    private UserGroupInformation getCurrentUser() {
        try {
            return UserGroupInformation.getCurrentUser();
        } catch (IOException e) {
            LOG.error("Failed to get current user", e);
            throw new RuntimeException(e);
        }
    }

    private RangerHivePlugin getOrCreatePlugin() {
        RangerHivePlugin plugin = hivePlugin;

        if (plugin == null) {
            synchronized (RangerHiveMetastoreAuthorizer.class) {
                plugin = hivePlugin;
                if (plugin == null) {
                    plugin = new RangerHivePlugin(appType);
                    plugin.init();
                    hivePlugin = plugin;
                    LOG.info("Initialized RangerHivePlugin for appType=" + appType);
                }
            }
        }

        return plugin;
    }

    private String getDBName(String str) {
        if (str == null) {
            return null;
        }

        int idx = str.indexOf('#');
        return (idx >= 0 && idx + 1 < str.length()) ? str.substring(idx + 1) : str;
    }

    @Override
    public Catalog filterCatalog(Catalog catalog) throws MetaException {
        return catalog;
    }

    @Override
    public List<String> filterDatabases(List<String> dbNames) throws MetaException {
        LOG.debug("==> RangerHiveMetastoreAuthorizer.filterDatabases(): dbs=" + dbNames);

        if (dbNames == null || dbNames.isEmpty()) {
            return Collections.emptyList();
        }

        RangerHivePlugin plugin = hivePlugin;
        if (plugin == null) {
            synchronized (RangerHiveMetastoreAuthorizer.class) {
                plugin = hivePlugin;
                if (plugin == null) {
                    plugin = new RangerHivePlugin(appType);
                    plugin.init();
                    hivePlugin = plugin;
                    LOG.info("Initialized RangerHivePlugin in filterDatabases for appType=" + appType);
                }
            }
        }

        List<String> allowed = new ArrayList<>();
        String user;

        try {
            UserGroupInformation ugi = getCurrentUser();
            user = ugi.getShortUserName();
        } catch (Exception e) {
            LOG.error("Failed to determine current user in filterDatabases, denying all", e);
            return Collections.emptyList();
        }

        HiveAuthzContext authzContext = new HiveAuthzContext.Builder().build();
        HiveAuthzSessionContext.Builder ssBuilder = new HiveAuthzSessionContext.Builder();
        ssBuilder.setClientType(HiveAuthzSessionContext.CLIENT_TYPE.HIVEMETASTORE);
        ssBuilder.setSessionString("HiveMetastore");
        HiveAuthzSessionContext ssCtx = ssBuilder.build();

        for (String dbName : dbNames) {
            RangerHiveAuditHandler auditHandler = new RangerHiveAuditHandler();
            try {
                RangerHiveResource resource = new RangerHiveResource(
                        HiveObjectType.DATABASE,
                        dbName
                );
                resource.setServiceDef(plugin.getServiceDef());

                RangerHiveAccessRequest req = new RangerHiveAccessRequest(
                        resource,
                        user,
                        null,
                        null,
                        HiveOperationType.SHOWDATABASES,
                        HiveAccessType.SELECT,
                        authzContext,
                        ssCtx
                );

                RangerRequestedResources requestedResources = new RangerRequestedResources();
                RangerAccessRequestUtil.setRequestedResourcesInContext(req.getContext(), requestedResources);

                RangerAccessResult res = plugin.isAccessAllowed(req, auditHandler);
                boolean isAllowed = (res != null && res.getIsAllowed());

                LOG.info("filterDatabases(): user=" + user +
                        ", db=" + dbName +
                        ", allowed=" + isAllowed);

                if (isAllowed) {
                    allowed.add(dbName);
                }
            } catch (Exception e) {
                LOG.error("Error checking access for db=" + dbName + ", denying it", e);
            }
        }

        LOG.info("filterDatabases(): user=" + user +
                ", input=" + dbNames +
                ", allowed=" + allowed);
        LOG.debug("<== RangerHiveMetastoreAuthorizer.filterDatabases()");
        return allowed;
    }

    @Override
    public Database filterDatabase(Database database) throws MetaException, NoSuchObjectException {
        if (database == null) {
            return null;
        }

        List<String> visible = filterDatabases(Collections.singletonList(database.getName()));
        if (visible.isEmpty()) {
            throw new NoSuchObjectException("Database " + database.getName() + " does not exist");
        }

        return database;
    }

    @Override
    public List<String> filterTableNames(String s, String s1, List<String> list) throws MetaException {
        LOG.debug("==> RangerHiveMetastoreAuthorizer.filterTableNames(): s=" + s + ", s1=" + s1 + ", tables=" + list);

        if (list == null || list.isEmpty()) {
            return Collections.emptyList();
        }

        String dbName = getDBName(s1);
        if (dbName == null) {
            dbName = s1;
        }

        List<String> result = new ArrayList<>(list.size());

        RangerHivePlugin plugin;
        try {
            plugin = getOrCreatePlugin();
        } catch (Exception e) {
            LOG.error("Failed to init RangerHivePlugin in filterTableNames, returning original list", e);
            return list;
        }

        String user;
        try {
            user = getCurrentUser().getUserName();
        } catch (RuntimeException e) {
            LOG.error("Failed to get current user in filterTableNames, returning original list", e);
            return list;
        }

        HiveAuthzContext authzContext = new HiveAuthzContext.Builder().build();
        HiveAuthzSessionContext.Builder contextBuilder = new HiveAuthzSessionContext.Builder();
        contextBuilder.setClientType(HiveAuthzSessionContext.CLIENT_TYPE.HIVEMETASTORE);
        contextBuilder.setSessionString("HiveMetastore");
        HiveAuthzSessionContext sessionContext =contextBuilder.build();

        for (String tableName : list) {
            RangerHiveResource resource = new RangerHiveResource(
                    HiveObjectType.TABLE,
                    dbName,
                    tableName);

            resource.setServiceDef(plugin.getServiceDef());

            RangerHiveAccessRequest request = new RangerHiveAccessRequest(
                    resource,
                    user,
                    null,
                    null,
                    HiveOperationType.SHOWTABLES,
                    HiveAccessType.SELECT,
                    authzContext,
                    sessionContext);

            RangerHiveAuditHandler auditHandler = new RangerHiveAuditHandler();

            try {
                RangerAccessResult accessResult = plugin.isAccessAllowed(request, auditHandler);

                if (accessResult == null || Boolean.TRUE.equals(accessResult.getIsAllowed())) {
                    result.add(tableName);
                } else {
                    LOG.debug("filterTableNames: hiding table [" + dbName + "." + tableName + "] for user [" + user + "]");
                }
            } catch (Exception e) {
                LOG.error("Error talking to Ranger in filterTableNames for table " + dbName + "." + tableName +
                        ", keeping table in result", e);
                result.add(tableName);
            } finally {
                try {
                    auditHandler.flushAudit();
                } catch (Throwable t) {
                    LOG.warn("Error flushing Ranger audit in filterTableNames", t);
                }
            }
        }

        LOG.debug("<== RangerHiveMetastoreAuthorizer.filterTableNames(): " + result);
        return result;
    }

    @Override
    public List<TableMeta> filterTableMetas(String s, String s1, List<TableMeta> tableMetas) throws MetaException {
        return filterTableMetas(tableMetas);
    }

    @Override
    public List<TableMeta> filterTableMetas(List<TableMeta> tableMetas) throws MetaException {
        return tableMetas;
    }

    @Override
    public Table filterTable(Table table) throws MetaException, NoSuchObjectException {
        if (table == null) {
            return null;
        }

        List<Table> filtered = filterTables(Collections.singletonList(table));

        if (filtered == null || filtered.isEmpty()) {
            throw new NoSuchObjectException(
                    String.format("Table %s does not exist (filtered by Ranger)", table.getTableName()));
        }

        return filtered.get(0);
    }

    @Override
    public List<Table> filterTables(List<Table> list) throws MetaException {
        LOG.debug("==> RangerHiveMetastoreAuthorizer.filterTables(): " + list);

        if (list == null || list.isEmpty()) {
            return Collections.emptyList();
        }

        RangerHivePlugin plugin;
        try {
            plugin = getOrCreatePlugin();
        } catch (Exception e) {
            LOG.error("Failed to init RangerHivePlugin in filterTables, returning original list", e);
            return list;
        }

        String user;
        try {
            user = getCurrentUser().getUserName();
        } catch (RuntimeException e) {
            LOG.error("Failed to get current user in filterTables, returning original list", e);
            return list;
        }

        HiveAuthzContext authzContext = new HiveAuthzContext.Builder().build();
        HiveAuthzSessionContext.Builder contextBuilder = new HiveAuthzSessionContext.Builder();
        contextBuilder.setClientType(HiveAuthzSessionContext.CLIENT_TYPE.HIVEMETASTORE);
        contextBuilder.setSessionString("HiveMetastore");
        HiveAuthzSessionContext sessionContext = contextBuilder.build();

        List<Table> result = new ArrayList<>(list.size());

        for (Table table : list) {
            if (table == null) {
                continue;
            }

            String dbName  = table.getDbName();
            String tblName = table.getTableName();

            RangerHiveResource resource = new RangerHiveResource(
                    HiveObjectType.TABLE,
                    dbName,
                    tblName);

            resource.setServiceDef(plugin.getServiceDef());

            RangerHiveAccessRequest request = new RangerHiveAccessRequest(
                    resource,
                    user,
                    null,
                    null,
                    HiveOperationType.SHOWTABLES,
                    HiveAccessType.SELECT,
                    authzContext,
                    sessionContext);

            RangerHiveAuditHandler auditHandler = new RangerHiveAuditHandler();

            try {
                RangerAccessResult accessResult = plugin.isAccessAllowed(request, auditHandler);

                if (accessResult == null || Boolean.TRUE.equals(accessResult.getIsAllowed())) {
                    result.add(table);
                } else {
                    LOG.debug("filterTables: hiding table [" + dbName + "." + tblName + "] for user [" + user + "]");
                }
            } catch (Exception e) {
                LOG.error("Error talking to Ranger in filterTables for " + dbName + "." + tblName +
                        ", keeping table in result", e);
                result.add(table);
            } finally {
                try {
                    auditHandler.flushAudit();
                } catch (Throwable t) {
                    LOG.warn("Error flushing Ranger audit in filterTables", t);
                }
            }
        }

        LOG.debug("<== RangerHiveMetastoreAuthorizer.filterTables(): " + result);
        return result;
    }

    @Override
    public List<Partition> filterPartitions(List<Partition> list) throws MetaException {
      return list;
    }

    @Override
    public List<PartitionSpec> filterPartitionSpecs(List<PartitionSpec> list) throws MetaException {
      return list;
    }

    @Override
    public Partition filterPartition(Partition partition) throws MetaException, NoSuchObjectException {
      return partition;
    }

    @Override
    public List<String> filterPartitionNames(String s, String s1, String s2, List<String> partitionNames) throws MetaException {
      return partitionNames;
    }

    @Override
    public List<String> filterDataConnectors(List<String> dcList) throws MetaException {
      throw new UnsupportedOperationException("Not supported yet");
    }
}