<?php

namespace Siberfx\RiskAnalyzer\Code;

/**
 * What is known about the local variables at one point in a function.
 * Properties of the current object are kept under "this->name".
 */
final class FlowState
{
    /** @var array<string, int> variables carrying input => the sinks it is still dangerous for */
    public array $tainted = [];

    /** @var array<string, int> the sinks a variable's runtime value matters for; 0: only ever held literals, absent: unknown */
    public array $dynamic = [];

    /** @var array<string, true> variables holding the request object */
    public array $requests = [];

    /** @var array<string, true> variables that went through Laravel validation */
    public array $validated = [];

    /** @var array<string, true> variables holding every submitted field ($request->all()) */
    public array $unfiltered = [];

    /** Whether this point is unreachable (after return, throw, break...). */
    public bool $dead = false;

    /**
     * The state where several paths meet: anything one of them may have done
     * counts, except on paths that ended.
     *
     * @param  non-empty-list<self>  $states
     */
    public static function join(array $states): self
    {
        $alive = array_values(array_filter($states, fn (self $state) => ! $state->dead));
        $dead = $alive === [];
        $states = $dead ? $states : $alive;
        $joined = clone array_shift($states);

        foreach ($states as $state) {
            $joined->merge($state);
        }

        $joined->dead = $dead;

        return $joined;
    }

    /**
     * Records that $name can only hold a harmless value here.
     */
    public function clean(string $name): void
    {
        unset($this->tainted[$name], $this->unfiltered[$name]);
        $this->dynamic[$name] = 0;
    }

    private function merge(self $other): void
    {
        // Validated on one path and free of input on the other is still validated.
        foreach ($this->validated + $other->validated as $name => $_) {
            if ((isset($this->validated[$name]) || ! isset($this->tainted[$name]))
                && (isset($other->validated[$name]) || ! isset($other->tainted[$name]))) {
                $this->validated[$name] = true;
            } else {
                unset($this->validated[$name]);
            }
        }

        foreach ($other->tainted as $name => $sinks) {
            $this->tainted[$name] = ($this->tainted[$name] ?? 0) | $sinks;
        }

        foreach ($this->dynamic as $name => $sinks) {
            if (isset($other->dynamic[$name])) {
                $this->dynamic[$name] = $sinks | $other->dynamic[$name];
            } else {
                unset($this->dynamic[$name]);
            }
        }

        $this->requests += $other->requests;
        $this->unfiltered += $other->unfiltered;
    }
}
