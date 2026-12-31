/*
 * CrimsonWasm - WebAssembly analysis for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonwasm.ui;

import java.util.HashMap;
import java.util.Map;
import java.util.function.BiFunction;
import javax.swing.table.AbstractTableModel;

/**
 * A read only table model. It asks for a cell value only one time. A sort reads each cell many
 * times, so the model keeps the values.
 */
@SuppressWarnings("serial")
final class RowsModel extends AbstractTableModel {

    private final String[] columns;
    private final Class<?>[] types;
    private int rows;
    private final Map<Long, Object> values = new HashMap<>();
    private BiFunction<Integer, Integer, Object> cells = (r, c) -> "";

    RowsModel(String[] columns, Class<?>[] types) {
        this.columns = columns;
        this.types = types;
    }

    void set(int rowCount, BiFunction<Integer, Integer, Object> source) {
        values.clear();
        rows = rowCount;
        cells = source;
        fireTableDataChanged();
    }

    void clear() {
        set(0, (r, c) -> "");
    }

    @Override
    public int getRowCount() {
        return rows;
    }

    @Override
    public int getColumnCount() {
        return columns.length;
    }

    @Override
    public String getColumnName(int column) {
        return columns[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return types == null ? String.class : types[column];
    }

    @Override
    public Object getValueAt(int row, int column) {
        long key = (long) row * columns.length + column;
        return values.computeIfAbsent(key, k -> cells.apply(row, column));
    }
}
