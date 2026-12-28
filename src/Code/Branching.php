<?php

namespace Siberfx\RiskAnalyzer\Code;

use PhpParser\Node;
use PhpParser\Node\Expr;

/**
 * An if, switch, loop or try that is being walked.
 */
final class Branching
{
    /** @var list<FlowState> the states of paths that already left the statement */
    public array $exits = [];

    /** What a catch block starts from. */
    public ?FlowState $thrown = null;

    /** Whether a switch case was entered. */
    public bool $started = false;

    public function __construct(
        public readonly Node $node,
        /** The function the statement is in: break does not leave a closure. */
        public readonly int $depth,
        /** What the next branch starts from. */
        public FlowState $base,
        /** The condition being visited, until it is done. */
        public ?Expr $condition = null,
    ) {}
}
