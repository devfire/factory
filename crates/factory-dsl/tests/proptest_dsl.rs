use factory_dsl::{
    ChoiceCondition, canonical_sha256, eval_condition, parse_and_validate, parse_and_validate_reader,
    parse_str,
};
use proptest::prelude::*;
use serde_json::json;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_parser(data in prop::collection::vec(any::<u8>(), 0..2048)) {
        drop(parse_and_validate_reader(data.as_slice()));
        if let Ok(s) = std::str::from_utf8(&data) {
            drop(parse_str(s));
            drop(parse_and_validate(s));
        }
    }

    #[test]
    fn canonical_sha256_is_invariant_to_state_order_and_comments(
        name in "[a-z][a-z0-9_-]{1,20}",
        comment in "[a-zA-Z0-9 _-]{0,40}",
        val in -1000i64..1000i64,
    ) {
        let yaml_a = format!(
            "# {comment}\nversion: \"1\"\nname: {name}\nstart_at: First\nstates:\n  First:\n    type: pass\n    result:\n      n: {val}\n    next: Second\n  Second:\n    type: succeed\n"
        );
        let yaml_b = format!(
            "states:\n  Second:\n    type: succeed\n  First:\n    next: Second\n    type: pass\n    result:\n      n: {val}\nstart_at: First\nname: {name}\nversion: '1'\n"
        );

        let def_a = parse_and_validate(&yaml_a).unwrap();
        let def_b = parse_and_validate(&yaml_b).unwrap();
        prop_assert_eq!(canonical_sha256(&def_a).unwrap(), canonical_sha256(&def_b).unwrap());
    }

    #[test]
    fn choice_double_negation_and_demorgan_laws_hold(
        a in any::<bool>(),
        b in any::<bool>(),
    ) {
        let ctx = json!({ "a": a, "b": b });
        let cond_a = ChoiceCondition::BooleanEquals {
            variable: "$.a".to_owned(),
            value: true,
        };
        let cond_b = ChoiceCondition::BooleanEquals {
            variable: "$.b".to_owned(),
            value: true,
        };

        let double_neg = ChoiceCondition::Not(Box::new(ChoiceCondition::Not(Box::new(
            cond_a.clone(),
        ))));
        prop_assert_eq!(
            eval_condition("S", &cond_a, &ctx, 1).unwrap(),
            eval_condition("S", &double_neg, &ctx, 1).unwrap()
        );

        // !(A && B) == (!A || !B)
        let lhs = ChoiceCondition::Not(Box::new(ChoiceCondition::And(vec![
            cond_a.clone(),
            cond_b.clone(),
        ])));
        let rhs = ChoiceCondition::Or(vec![
            ChoiceCondition::Not(Box::new(cond_a)),
            ChoiceCondition::Not(Box::new(cond_b)),
        ]);
        prop_assert_eq!(
            eval_condition("S", &lhs, &ctx, 1).unwrap(),
            eval_condition("S", &rhs, &ctx, 1).unwrap()
        );
    }
}
