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
package com.crimsonwall.crimsonwasm.dotnet;

/** A file that holds a .NET assembly. The metadata reader uses only this interface. */
public interface CliImage {

    /**
     * Gets the file offset of the CLI header.
     *
     * @return the offset, or -1 when there is no header
     */
    long cliHeaderOffset();

    /**
     * Converts a relative virtual address to a file offset.
     *
     * @param rva the address
     * @return the file offset, or -1 when no section holds the address
     */
    long rvaToOffset(long rva);
}
