/*
 * ZDNS Copyright 2022 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

package cachehash

import (
	"fmt"
	"hash/crc32"
)

type ShardedCacheHash struct {
	shards    []CacheHash
	shardsLen int
}

func (c *ShardedCacheHash) Init(maxLen int, shards int) {
	c.shardsLen = shards
	shardLen := maxLen / shards
	// Distribute the remainder so the shards' capacities sum to maxLen
	// instead of truncating it away (e.g. 10000 over 4096 shards would
	// otherwise hold only 8192 entries).
	remainder := maxLen % shards
	c.shards = make([]CacheHash, shards)
	for i := 0; i < shards; i++ {
		size := shardLen
		if i < remainder {
			size++
		}
		c.shards[i].Init(size)
	}
}

func (c *ShardedCacheHash) getShardID(k any) int {
	kb := []byte(fmt.Sprintf("%v", k))
	hash := int(crc32.ChecksumIEEE(kb))
	// crc32 returns a 32-bit unsigned integer. On 32-bit systems, this int cast can return negative values.
	// To ensure we always have 0 <= shard ID < shardsLen, we take the absolute value of the hash.
	if hash < 0 {
		hash = -hash
	}
	return hash % c.shardsLen
}

func (c *ShardedCacheHash) getShard(k any) *CacheHash {
	return &c.shards[c.getShardID(k)]
}

func (c *ShardedCacheHash) Add(k any, v any) (didExist, didEject bool) {
	return c.getShard(k).Upsert(k, v)
}

func (c *ShardedCacheHash) Get(k any) (any, bool) {
	return c.getShard(k).Get(k)
}

func (c *ShardedCacheHash) GetNoMove(k any) (any, bool) {
	return c.getShard(k).GetNoMove(k)
}

func (c *ShardedCacheHash) Has(k any) bool {
	return c.getShard(k).Has(k)
}

func (c *ShardedCacheHash) Delete(k any) (any, bool) {
	return c.getShard(k).Delete(k)
}

func (c *ShardedCacheHash) RegisterCB(newCB func(any, any)) {
	for i := 0; i < c.shardsLen; i++ {
		c.shards[i].RegisterCB(newCB)
	}
}

func (c *ShardedCacheHash) Lock(k any) {
	c.getShard(k).Lock()
}

func (c *ShardedCacheHash) Unlock(k any) {
	c.getShard(k).Unlock()
}
