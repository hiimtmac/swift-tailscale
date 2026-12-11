// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Store

typealias StoreDatabase = Store::StoreDatabase<TestSchema>
typealias StoreSnapshot = Store::StoreSnapshot<TestSchema>
typealias StoreTransaction = Store::StoreTransaction<TestSchema>
typealias KVStore<C: Clock> = Store::KVStore<TestSchema, C> where C.Duration == Duration

struct TestSchema: StoreSchema {
	var IterationRows = TableStorage<IterationRows>()
	var Posts = TableStorage<Posts>()
	var Plain = TableStorage<Plain>()
	var Words = TableStorage<Words>()
	var SizedStrings = TableStorage<SizedStrings>()
	var IndexDeclarationOrderTests_Rows = TableStorage<IndexDeclarationOrderTests.Rows>()
	var Items = TableStorage<Items>()
	var RetainedRows = TableStorage<RetainedRows>()
	var AliasedRows = TableStorage<AliasedRows>()
	var Users = TableStorage<Users>()
	var People = TableStorage<People>()
	var PoisonUsers = TableStorage<PoisonUsers>()
	var AssertingUsers = TableStorage<AssertingUsers>()
	var NotifiedItems = TableStorage<NotifiedItems>()
	var DocNodes = TableStorage<DocNodes>()
	var GraphNodes = TableStorage<GraphNodes>()
	var GraphEdges = TableStorage<GraphEdges>()
	var IndexedNodes = TableStorage<IndexedNodes>()
	var StoreArchitectureTests_Rows = TableStorage<StoreArchitectureTests.Rows>()
	var StoreArchitectureTests_MultiRows = TableStorage<StoreArchitectureTests.MultiRows>()
	var Counters = TableStorage<Counters>()
	var Quiet: Quiet.Value?
	var NotifiedShared: NotifiedShared.Value?
	var Count: Count.Value?
	var NotifiedCount: NotifiedCount.Value?
	var DocFoo: DocFoo.Value?
	var GraphID: GraphID.Value?
	var Label: Label.Value?
	var Boxed: Boxed.Value?
	var Shared: Shared.Value?

	var defaultCount = DefaultCount.defaultValue
	var quietDefaultCount = QuietDefaultCount.defaultValue

	init() {}

	func checkConsistent() throws(StoreError) {
		try IterationRows.checkConsistent()
		try Posts.checkConsistent()
		try Plain.checkConsistent()
		try Words.checkConsistent()
		try SizedStrings.checkConsistent()
		try IndexDeclarationOrderTests_Rows.checkConsistent()
		try Items.checkConsistent()
		try RetainedRows.checkConsistent()
		try AliasedRows.checkConsistent()
		try Users.checkConsistent()
		try People.checkConsistent()
		try PoisonUsers.checkConsistent()
		try AssertingUsers.checkConsistent()
		try NotifiedItems.checkConsistent()
		try DocNodes.checkConsistent()
		try GraphNodes.checkConsistent()
		try GraphEdges.checkConsistent()
		try IndexedNodes.checkConsistent()
		try StoreArchitectureTests_Rows.checkConsistent()
		try StoreArchitectureTests_MultiRows.checkConsistent()
		try Counters.checkConsistent()
	}
}

extension IterationRows {
	typealias Indexes = IndexStorage<IterationIndex>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.IterationRows }
}

extension IterationIndex {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension Posts {
	typealias Indexes = IndexStorage<PostTag>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.Posts }
}

extension PostTag {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension Plain {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.Plain }
}

extension Words {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.Words }
}

extension SizedStrings {
	typealias Indexes = IndexStorage<StringLength>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.SizedStrings }
}

extension StringLength {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension IndexDeclarationOrderTests.Rows {
	typealias Indexes = IndexPair<
		IndexStorage<IndexDeclarationOrderTests.First>, IndexStorage<IndexDeclarationOrderTests.Second>
	>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.IndexDeclarationOrderTests_Rows }
}

extension IndexDeclarationOrderTests.First {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.first }
}

extension IndexDeclarationOrderTests.Second {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest }
}

extension Items {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.Items }
}

extension RetainedRows {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.RetainedRows }
}

extension AliasedRows {
	typealias Indexes = IndexStorage<Aliases>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.AliasedRows }
}

extension Aliases {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension Users {
	typealias Indexes = IndexStorage<UserName>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.Users }
}

extension UserName {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension People {
	typealias Indexes = IndexPair<IndexStorage<PersonEmail>, IndexStorage<PersonUsername>>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.People }
}

extension PersonEmail {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.first }
}

extension PersonUsername {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest }
}

extension PoisonUsers {
	typealias Indexes = IndexPair<IndexStorage<PoisonName>, IndexStorage<PoisonEmail>>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.PoisonUsers }
}

extension PoisonName {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.first }
}

extension PoisonEmail {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest }
}

extension AssertingUsers {
	typealias Indexes = IndexStorage<AssertingName>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.AssertingUsers }
}

extension AssertingName {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension NotifiedItems {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.NotifiedItems }
}

extension DocNodes {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.DocNodes }
}

extension GraphNodes {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.GraphNodes }
}

extension GraphEdges {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.GraphEdges }
}

extension IndexedNodes {
	typealias Indexes = IndexPair<IndexStorage<NodeA>, IndexPair<IndexStorage<NodeB>, IndexStorage<NodeC>>>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.IndexedNodes }
}

extension NodeA {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.first }
}

extension NodeB {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.first }
}

extension NodeC {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest }
}

extension StoreArchitectureTests.Rows {
	typealias Indexes = IndexStorage<StoreArchitectureTests.Secondary>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.StoreArchitectureTests_Rows }
}

extension StoreArchitectureTests.Secondary {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension StoreArchitectureTests.MultiRows {
	typealias Indexes = IndexStorage<StoreArchitectureTests.MultiIndex>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.StoreArchitectureTests_MultiRows }
}

extension StoreArchitectureTests.MultiIndex {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }
}

extension Counters {
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TestSchema, TableStorage<Self>> { \.Counters }
}

extension Quiet {
	static var path: WritableKeyPath<TestSchema, Value?> { \.Quiet }
}

extension NotifiedShared {
	static var path: WritableKeyPath<TestSchema, Value?> { \.NotifiedShared }
}

extension Count {
	static var path: WritableKeyPath<TestSchema, Value?> { \.Count }
}

extension NotifiedCount {
	static var path: WritableKeyPath<TestSchema, Value?> { \.NotifiedCount }
}

extension DocFoo {
	static var path: WritableKeyPath<TestSchema, Value?> { \.DocFoo }
}

extension GraphID {
	static var path: WritableKeyPath<TestSchema, Value?> { \.GraphID }
}

extension Label {
	static var path: WritableKeyPath<TestSchema, Value?> { \.Label }
}

extension Boxed {
	static var path: WritableKeyPath<TestSchema, Value?> { \.Boxed }
}

extension Shared {
	static var path: WritableKeyPath<TestSchema, Value?> { \.Shared }
}
